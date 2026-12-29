import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from analizar_auth import analyze
from detectar_web import detect
from integridad import compare, snapshot


class Deteccion(unittest.TestCase):
    def test_fuerza_bruta_con_acceso(self):
        alerts = analyze((ROOT / "muestras/auth.log").read_text().splitlines())
        self.assertEqual([(a["ip"], a["severidad"]) for a in alerts], [("203.0.113.5", "CRÍTICA")])

    def test_ataques_web(self):
        kinds = [a["tipo"] for a in detect((ROOT / "muestras/access.log").read_text().splitlines())]
        self.assertEqual(kinds, ["Inyección SQL", "XSS", "Path traversal", "Ficheros sensibles"])

    def test_integridad(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, "a.txt")
            f.write_text("uno")
            base = snapshot(d)
            f.write_text("dos")
            self.assertEqual(compare(base, snapshot(d))["modificados"], ["a.txt"])


if __name__ == "__main__":
    unittest.main()
