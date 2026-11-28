import os
import tempfile
import unittest

import app as tienda


class TestTiendaSegura(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path_original = tienda.DB_PATH
        self.facturas_dir_original = tienda.FACTURAS_DIR
        self.testing_original = tienda.app.config["TESTING"]

        tienda.DB_PATH = os.path.join(self.temp_dir.name, "tienda.db")
        tienda.FACTURAS_DIR = os.path.join(self.temp_dir.name, "facturas")
        tienda.app.config["TESTING"] = True

        tienda.init_db()
        self.client = tienda.app.test_client()

    def tearDown(self):
        tienda.DB_PATH = self.db_path_original
        tienda.FACTURAS_DIR = self.facturas_dir_original
        tienda.app.config["TESTING"] = self.testing_original
        self.temp_dir.cleanup()

    def test_inicio(self):
        respuesta = self.client.get("/")
        self.assertEqual(respuesta.status_code, 200)
        self.assertIn(b"TiendaSegura", respuesta.data)

    def test_health(self):
        respuesta = self.client.get("/health")
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(respuesta.get_json(), {"status": "ok"})

    def test_buscar_producto(self):
        respuesta = self.client.get("/buscar", query_string={"q": "Running"})
        self.assertEqual(respuesta.status_code, 200)
        self.assertIn(b"Zapatilla Running", respuesta.data)

    def test_login_valido(self):
        respuesta = self.client.post(
            "/login",
            data={"usuario": "jperez", "password": "123456"},
        )
        self.assertEqual(respuesta.status_code, 302)
        self.assertEqual(respuesta.headers["Location"], "/perfil/2")

        with self.client.session_transaction() as sesion:
            self.assertEqual(sesion["usuario"], "jperez")

    def test_login_invalido(self):
        respuesta = self.client.post(
            "/login",
            data={"usuario": "jperez", "password": "incorrecta"},
        )
        self.assertEqual(respuesta.status_code, 401)

        with self.client.session_transaction() as sesion:
            self.assertNotIn("usuario", sesion)


if __name__ == "__main__":
    unittest.main()
