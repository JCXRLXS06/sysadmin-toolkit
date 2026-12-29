#!/usr/bin/env python3
"""Revisa las cabeceras de seguridad HTTP de una web propia."""
import sys
import urllib.error
import urllib.request

HEADERS = ["Strict-Transport-Security", "Content-Security-Policy",
           "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"]

if len(sys.argv) != 2 or not sys.argv[1].startswith(("http://", "https://")):
    sys.exit("Uso: cabeceras.py https://tu-web")
try:
    r = urllib.request.urlopen(sys.argv[1], timeout=10)
except urllib.error.HTTPError as e:
    r = e
except urllib.error.URLError as e:
    sys.exit(f"No se pudo conectar: {e.reason}")
found = 0
for h in HEADERS:
    ok = h in r.headers
    found += ok
    print(f"{'✅' if ok else '❌'} {h}")
print(f"{found}/{len(HEADERS)} cabeceras presentes")
