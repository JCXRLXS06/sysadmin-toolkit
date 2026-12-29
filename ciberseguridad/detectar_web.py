#!/usr/bin/env python3
"""Busca patrones de ataque en un access.log de Apache o Nginx (MITRE ATT&CK T1190)."""
import re
import sys
from urllib.parse import unquote_plus

RULES = {
    "Inyección SQL": r"union\s+(all\s+)?select|'\s*or\s+'?\d+'?\s*=\s*'?\d|information_schema|sleep\(\d",
    "XSS": r"<script|javascript:|onerror\s*=",
    "Path traversal": r"\.\./|/etc/passwd",
    "Ficheros sensibles": r"/\.env\b|/\.git/|/wp-config\.php",
}
LINE = re.compile(r'^(\S+) .*?"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS) (\S+)[^"]*" (\d{3})')


def detect(lines):
    for line in lines:
        m = LINE.search(line)
        if not m:
            continue
        ip, path, status = m.groups()
        decoded = unquote_plus(unquote_plus(path))
        for name, rule in RULES.items():
            if re.search(rule, decoded, re.I):
                yield {"ip": ip, "tipo": name, "estado": int(status), "ruta": path}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Uso: detectar_web.py access.log")
    with open(sys.argv[1], errors="replace") as f:
        for a in detect(f):
            # repr() evita que un log manipulado inyecte secuencias en la terminal
            print(f"{a['ip']:<16} {a['tipo']:<20} {a['estado']}  {a['ruta']!r}")
