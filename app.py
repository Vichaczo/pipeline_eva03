"""TiendaSegura - OCY1102"""

import hmac
import json
import logging
import os
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path

from flask import Flask, abort, g, redirect, render_template_string, request, session, url_for
from jinja2 import DictLoader
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash


def variable_obligatoria(nombre):
    valor = os.environ.get(nombre)
    if not valor:
        raise RuntimeError(f"Falta la variable de entorno {nombre}")
    return valor


app = Flask(__name__)
clave = variable_obligatoria("SECRET_KEY")
if len(clave) < 32:
    raise RuntimeError("SECRET_KEY debe tener al menos 32 caracteres")

app.config.update(
    SECRET_KEY=clave,
    DEBUG=False,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1",
    MAX_CONTENT_LENGTH=64 * 1024,
)

DB_PATH = os.path.join(os.path.dirname(__file__), "data", "tienda.db")
FACTURAS_DIR = os.path.join(os.path.dirname(__file__), "data", "facturas")
ADMIN_USER = "admin"

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("tiendasegura")

metrics = PrometheusMetrics(app)
metrics.info("tiendasegura_info", "Información de la aplicación", version="2.0.0")
LOGIN_OK = Counter("tiendasegura_login_exitoso_total", "Logins exitosos")
LOGIN_FAIL = Counter("tiendasegura_login_fallido_total", "Logins fallidos")

BASE = """<!doctype html>
<html lang="es">
<head><meta charset="utf-8"><title>TiendaSegura</title></head>
<body>
<h1>TiendaSegura</h1>
<nav>
<a href="/">Inicio</a> | <a href="/buscar">Buscar</a> |
<a href="/comentarios">Comentarios</a> | <a href="/preferencias">Preferencias</a> |
{% if session.get('id') %}
<a href="{{ url_for('perfil', user_id=session['id']) }}">Mi perfil</a>
<form action="{{ url_for('logout') }}" method="post">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<button type="submit">Salir</button></form>
{% else %}<a href="/login">Login</a>{% endif %}
</nav><hr>
{% block contenido %}{% endblock %}
</body></html>"""
app.jinja_loader = DictLoader({"base.html": BASE})


def pagina(plantilla, **datos):
    return render_template_string(
        "{% extends 'base.html' %}{% block contenido %}" + plantilla + "{% endblock %}",
        **datos,
    )


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def verificar_csrf():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        esperado = session.get("csrf_token")
        recibido = request.form.get("csrf_token", "")
        if not isinstance(esperado, str) or not isinstance(recibido, str):
            abort(400)
        if not hmac.compare_digest(esperado.encode(), recibido.encode()):
            abort(400)


@app.after_request
def cabeceras_seguridad(respuesta):
    respuesta.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'none'; style-src 'self'; "
        "img-src 'self'; object-src 'none'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    )
    respuesta.headers["X-Frame-Options"] = "DENY"
    respuesta.headers["X-Content-Type-Options"] = "nosniff"
    respuesta.headers["Referrer-Policy"] = "no-referrer"
    respuesta.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    respuesta.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    respuesta.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    respuesta.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    respuesta.headers["Cache-Control"] = "no-store"
    if request.is_secure:
        respuesta.headers["Strict-Transport-Security"] = "max-age=31536000"
    return respuesta


@app.errorhandler(HTTPException)
def error_http(error):
    respuesta = error.get_response()
    respuesta.set_data(pagina("<p>Solicitud no disponible ({{ codigo }}).</p>", codigo=error.code))
    respuesta.content_type = "text/html; charset=utf-8"
    return respuesta


@app.errorhandler(500)
def error_interno(error):
    return pagina("<p>Error interno del servidor.</p>"), 500


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    Path(FACTURAS_DIR).mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        existe = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='usuarios'"
        ).fetchone()
        if existe:
            hashes = conn.execute("SELECT password FROM usuarios").fetchall()
            if any(not isinstance(h[0], str) or not h[0].startswith(("scrypt:", "pbkdf2:")) for h in hashes):
                raise RuntimeError("La base existente requiere migración de contraseñas; no se modificó")
            return

        usuarios = [
            (1, ADMIN_USER, generate_password_hash(variable_obligatoria("ADMIN_PASS")), "admin@tiendasegura.cl", "admin"),
            (2, "jperez", generate_password_hash(variable_obligatoria("JPEREZ_PASS")), "jperez@correo.cl", "cliente"),
            (3, "mgonzalez", generate_password_hash(variable_obligatoria("MGONZALEZ_PASS")), "mgonzalez@correo.cl", "cliente"),
        ]
        conn.executescript("""
            CREATE TABLE usuarios (
                id INTEGER PRIMARY KEY, usuario TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL, email TEXT NOT NULL, rol TEXT NOT NULL
            );
            CREATE TABLE productos (id INTEGER PRIMARY KEY, nombre TEXT, precio INTEGER);
            CREATE TABLE comentarios (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
        """)
        conn.executemany("INSERT INTO usuarios VALUES (?,?,?,?,?)", usuarios)
        conn.executemany("INSERT INTO productos VALUES (?,?,?)", [
            (1, "Zapatilla Running", 49990), (2, "Zapato Formal", 59990),
            (3, "Sandalia Verano", 19990), (4, "Bota Trekking", 89990),
        ])
    for identificador in (1, 2, 3):
        ruta = Path(FACTURAS_DIR) / f"factura_{identificador}.txt"
        if not ruta.exists():
            ruta.write_text(f"Factura N° {1000 + identificador} - TiendaSegura\n", encoding="utf-8")


def usuario_actual():
    identificador = session.get("id")
    if not isinstance(identificador, int):
        return None
    return get_db().execute(
        "SELECT id, usuario, email, rol FROM usuarios WHERE id = ?", (identificador,)
    ).fetchone()


def exigir_usuario():
    usuario = usuario_actual()
    if usuario is None:
        abort(401)
    return usuario


def autorizado(usuario, propietario):
    return usuario["id"] == propietario or usuario["rol"] == "admin"


@app.route("/")
def inicio():
    return pagina("<p>Bienvenido, {{ usuario }}.</p><p>Tu tienda de calzado favorita.</p>",
                  usuario=session.get("usuario", "visitante"))


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return pagina("""<form method="post">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        Usuario: <input name="usuario" maxlength="80" required><br>
        Contraseña: <input name="password" type="password" maxlength="256" required><br>
        <button type="submit">Ingresar</button></form>""")
    usuario = request.form.get("usuario", "")
    password = request.form.get("password", "")
    if len(usuario) > 80 or len(password) > 256:
        abort(400)
    fila = get_db().execute("SELECT id, usuario, password FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
    if fila and check_password_hash(fila["password"], password):
        LOGIN_OK.inc()
        session.clear()
        session["id"] = fila["id"]
        session["usuario"] = fila["usuario"]
        return redirect(url_for("perfil", user_id=fila["id"]))
    LOGIN_FAIL.inc()
    return pagina("<p>Usuario o contraseña incorrectos.</p>"), 401


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("inicio"))


@app.route("/perfil/<int:user_id>")
def perfil(user_id):
    actual = exigir_usuario()
    if not autorizado(actual, user_id):
        abort(403)
    fila = get_db().execute("SELECT id, usuario, email, rol FROM usuarios WHERE id = ?", (user_id,)).fetchone()
    if fila is None:
        abort(404)
    return pagina("""<h2>Perfil de {{ usuario.usuario }}</h2>
        <p>Email: {{ usuario.email }}</p><p>Rol: {{ usuario.rol }}</p>
        <a href="{{ url_for('factura', archivo='factura_' ~ usuario.id ~ '.txt') }}">Ver factura</a>""", usuario=fila)


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "")
    if len(q) > 100:
        abort(400)
    filas = get_db().execute("SELECT nombre, precio FROM productos WHERE nombre LIKE ?", (f"%{q}%",)).fetchall()
    return pagina("""<form><input name="q" value="{{ q }}" maxlength="100"><button>Buscar</button></form>
        <p>Resultados para: {{ q }}</p><ul>{% for f in filas %}<li>{{ f.nombre }} - ${{ f.precio }}</li>{% endfor %}</ul>""", q=q, filas=filas)


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        autor = request.form.get("autor", "anónimo").strip() or "anónimo"
        texto = request.form.get("texto", "").strip()
        if len(autor) > 80 or not texto or len(texto) > 1000:
            abort(400)
        db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
        db.commit()
        return redirect(url_for("comentarios"))
    filas = db.execute("SELECT autor, texto FROM comentarios ORDER BY id").fetchall()
    return pagina("""<form method="post">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        Nombre: <input name="autor" maxlength="80"><br>
        Comentario: <textarea name="texto" maxlength="1000" required></textarea><br>
        <button>Publicar</button></form>
        <ul>{% for f in filas %}<li><b>{{ f.autor }}</b>: {{ f.texto }}</li>{% endfor %}</ul>""", filas=filas)


@app.route("/diagnostico")
def diagnostico():
    abort(410)


@app.route("/factura")
def factura():
    actual = exigir_usuario()
    archivo = request.args.get("archivo", "")
    propietario = get_db().execute("SELECT id FROM usuarios").fetchall()
    identificador = next((f["id"] for f in propietario if archivo == f"factura_{f['id']}.txt"), None)
    if identificador is None:
        abort(404)
    if not autorizado(actual, identificador):
        abort(403)
    directorio = Path(FACTURAS_DIR).resolve()
    ruta = (directorio / f"factura_{identificador}.txt").resolve()
    if ruta.parent != directorio or not ruta.is_file():
        abort(404)
    return pagina("<pre>{{ contenido }}</pre>", contenido=ruta.read_text(encoding="utf-8"))


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    if request.method == "POST":
        datos = request.form.get("datos", "")
        if len(datos) > 1000:
            abort(400)
        try:
            prefs = json.loads(datos)
        except (ValueError, RecursionError):
            abort(400)
        if not isinstance(prefs, dict) or set(prefs) != {"tema", "idioma"}:
            abort(400)
        if prefs["tema"] not in ("claro", "oscuro") or prefs["idioma"] not in ("es", "en"):
            abort(400)
        return pagina("<p>Preferencias importadas: {{ prefs }}</p>", prefs=prefs)
    return pagina("""<form method="post">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        Preferencias en JSON:<br><textarea name="datos" cols="60">{{ ejemplo }}</textarea><br>
        <button>Importar</button></form>""", ejemplo=json.dumps({"tema": "oscuro", "idioma": "es"}))


@app.route("/vista-previa")
def vista_previa():
    abort(410)


@app.route("/admin/usuarios")
def admin_usuarios():
    actual = exigir_usuario()
    if actual["rol"] != "admin":
        abort(403)
    filas = get_db().execute("SELECT id, usuario, email, rol FROM usuarios ORDER BY id").fetchall()
    return pagina("""<h2>Usuarios</h2><ul>{% for f in filas %}
        <li>{{ f.id }} - {{ f.usuario }} - {{ f.email }} - {{ f.rol }}</li>{% endfor %}</ul>""", filas=filas)


@app.route("/api/pagos/config")
def config_pagos():
    abort(410)


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
