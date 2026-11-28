import json
import os
import secrets
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))
os.environ.setdefault("ADMIN_PASS", secrets.token_urlsafe(24))
os.environ.setdefault("JPEREZ_PASS", secrets.token_urlsafe(24))
os.environ.setdefault("MGONZALEZ_PASS", secrets.token_urlsafe(24))

import app as tienda
from werkzeug.security import check_password_hash


class FormularioCSRF(HTMLParser):
    def __init__(self):
        super().__init__()
        self.token = None

    def handle_starttag(self, tag, attrs):
        atributos = dict(attrs)
        if tag == "input" and atributos.get("name") == "csrf_token":
            self.token = atributos.get("value")


class TestTiendaSegura(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.temporal = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporal.cleanup)
        cls.db_original = tienda.DB_PATH
        cls.facturas_original = tienda.FACTURAS_DIR
        cls.config_original = {k: tienda.app.config[k] for k in ("TESTING", "SESSION_COOKIE_SECURE")}
        cls.addClassCleanup(cls.restaurar_configuracion)
        tienda.DB_PATH = str(Path(cls.temporal.name) / "tienda.db")
        tienda.FACTURAS_DIR = str(Path(cls.temporal.name) / "facturas")
        tienda.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
        tienda.init_db()

    @classmethod
    def restaurar_configuracion(cls):
        tienda.DB_PATH = cls.db_original
        tienda.FACTURAS_DIR = cls.facturas_original
        tienda.app.config.update(cls.config_original)

    def setUp(self):
        self.cliente = tienda.app.test_client()

    def obtener_csrf(self, ruta="/login"):
        respuesta = self.cliente.get(ruta)
        self.assertEqual(respuesta.status_code, 200)
        formulario = FormularioCSRF()
        formulario.feed(respuesta.get_data(as_text=True))
        self.assertTrue(formulario.token)
        return formulario.token

    def iniciar_sesion(self, usuario="jperez", password=None):
        if password is None:
            password = os.environ["JPEREZ_PASS"]
        return self.cliente.post("/login", data={
            "usuario": usuario,
            "password": password,
            "csrf_token": self.obtener_csrf(),
        })

    def test_inicio(self):
        respuesta = self.cliente.get("/")
        self.assertEqual(respuesta.status_code, 200)
        self.assertIn("TiendaSegura", respuesta.get_data(as_text=True))

    def test_health(self):
        respuesta = self.cliente.get("/health")
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(respuesta.get_json(), {"status": "ok"})

    def test_buscar_producto(self):
        respuesta = self.cliente.get("/buscar", query_string={"q": "Running"})
        self.assertEqual(respuesta.status_code, 200)
        self.assertIn("Zapatilla Running", respuesta.get_data(as_text=True))

    def test_login_valido(self):
        respuesta = self.iniciar_sesion()
        self.assertEqual(respuesta.status_code, 302)
        self.assertTrue(respuesta.headers["Location"].endswith("/perfil/2"))

    def test_login_invalido(self):
        self.assertEqual(self.iniciar_sesion(password="incorrecta").status_code, 401)

    def test_login_sin_csrf(self):
        respuesta = self.cliente.post("/login", data={
            "usuario": "jperez", "password": os.environ["JPEREZ_PASS"]
        })
        self.assertEqual(respuesta.status_code, 400)

    def test_login_csrf_invalido(self):
        self.obtener_csrf()
        respuesta = self.cliente.post("/login", data={
            "usuario": "jperez", "password": os.environ["JPEREZ_PASS"],
            "csrf_token": "token-invalido"
        })
        self.assertEqual(respuesta.status_code, 400)

    def test_login_sql_injection(self):
        respuesta = self.iniciar_sesion(usuario="' OR 1=1 --", password="incorrecta")
        self.assertEqual(respuesta.status_code, 401)

    def test_password_almacenada_como_hash(self):
        with tienda.app.app_context():
            fila = tienda.get_db().execute(
                "SELECT password FROM usuarios WHERE usuario = ?", ("jperez",)
            ).fetchone()
            self.assertNotEqual(fila["password"], os.environ["JPEREZ_PASS"])
            self.assertTrue(check_password_hash(fila["password"], os.environ["JPEREZ_PASS"]))

    def test_perfil_sin_sesion(self):
        self.assertEqual(self.cliente.get("/perfil/2").status_code, 401)

    def test_perfil_propio(self):
        self.iniciar_sesion()
        respuesta = self.cliente.get("/perfil/2")
        self.assertEqual(respuesta.status_code, 200)
        self.assertIn("jperez", respuesta.get_data(as_text=True))

    def test_perfil_ajeno(self):
        self.iniciar_sesion()
        self.assertEqual(self.cliente.get("/perfil/3").status_code, 403)

    def test_factura_propia(self):
        self.iniciar_sesion()
        respuesta = self.cliente.get("/factura", query_string={"archivo": "factura_2.txt"})
        self.assertEqual(respuesta.status_code, 200)
        self.assertIn("1002", respuesta.get_data(as_text=True))

    def test_factura_ajena(self):
        self.iniciar_sesion()
        respuesta = self.cliente.get("/factura", query_string={"archivo": "factura_3.txt"})
        self.assertEqual(respuesta.status_code, 403)

    def test_factura_ruta_arbitraria(self):
        self.iniciar_sesion()
        respuesta = self.cliente.get("/factura", query_string={"archivo": "../tienda.db"})
        self.assertEqual(respuesta.status_code, 404)

    def test_cliente_no_es_admin_por_parametro(self):
        self.iniciar_sesion()
        self.assertEqual(self.cliente.get("/admin/usuarios?rol=admin").status_code, 403)

    def test_admin_autorizado(self):
        self.assertEqual(self.iniciar_sesion("admin", os.environ["ADMIN_PASS"]).status_code, 302)
        respuesta = self.cliente.get("/admin/usuarios")
        self.assertEqual(respuesta.status_code, 200)
        self.assertIn("jperez", respuesta.get_data(as_text=True))
        self.assertNotIn(os.environ["ADMIN_PASS"], respuesta.get_data(as_text=True))

    def test_busqueda_escapa_html(self):
        entrada = "<script>alert(1)</script>"
        respuesta = self.cliente.get("/buscar", query_string={"q": entrada})
        html = respuesta.get_data(as_text=True)
        self.assertEqual(respuesta.status_code, 200)
        self.assertNotIn(entrada, html)
        self.assertIn("&lt;script&gt;", html)

    def test_comentario_escapa_html(self):
        entrada = "<script>alert(1)</script>"
        respuesta = self.cliente.post("/comentarios", data={
            "autor": "prueba", "texto": entrada,
            "csrf_token": self.obtener_csrf("/comentarios")
        }, follow_redirects=True)
        html = respuesta.get_data(as_text=True)
        self.assertEqual(respuesta.status_code, 200)
        self.assertNotIn(entrada, html)
        self.assertIn("&lt;script&gt;", html)

    def test_preferencias_validas(self):
        respuesta = self.cliente.post("/preferencias", data={
            "datos": json.dumps({"tema": "oscuro", "idioma": "es"}),
            "csrf_token": self.obtener_csrf("/preferencias")
        })
        self.assertEqual(respuesta.status_code, 200)

    def test_preferencias_invalidas(self):
        respuesta = self.cliente.post("/preferencias", data={
            "datos": "no es JSON", "csrf_token": self.obtener_csrf("/preferencias")
        })
        self.assertEqual(respuesta.status_code, 400)

    def test_funciones_retiradas(self):
        for ruta in ("/diagnostico", "/vista-previa", "/api/pagos/config"):
            with self.subTest(ruta=ruta):
                self.assertEqual(self.cliente.get(ruta).status_code, 410)

    def test_cabeceras_seguridad(self):
        respuesta = self.cliente.get("/")
        self.assertIn("frame-ancestors 'none'", respuesta.headers["Content-Security-Policy"])
        self.assertEqual(respuesta.headers["X-Frame-Options"], "DENY")
        self.assertEqual(respuesta.headers["X-Content-Type-Options"], "nosniff")

    def test_cookie_sesion(self):
        respuesta = self.cliente.get("/login")
        cookie = respuesta.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)

    def test_logout(self):
        self.iniciar_sesion()
        token = self.obtener_csrf("/perfil/2")
        respuesta = self.cliente.post("/logout", data={"csrf_token": token})
        self.assertEqual(respuesta.status_code, 302)
        self.assertEqual(self.cliente.get("/perfil/2").status_code, 401)

    def test_metrics(self):
        respuesta = self.cliente.get("/metrics")
        self.assertEqual(respuesta.status_code, 200)
        self.assertIn("tiendasegura_info", respuesta.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
