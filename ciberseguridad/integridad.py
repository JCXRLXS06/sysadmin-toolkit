#!/usr/bin/env python3
"""Vigila la integridad de una carpeta comparando hashes SHA-256."""
import argparse
import hashlib
import json
import sys
from pathlib import Path


def snapshot(folder):
    out = {}
    for f in sorted(Path(folder).rglob("*")):
        if f.is_file() and not f.is_symlink():
            out[f.relative_to(folder).as_posix()] = hashlib.sha256(f.read_bytes()).hexdigest()
    return out


def compare(old, new):
    return {"nuevos": sorted(new.keys() - old.keys()),
            "borrados": sorted(old.keys() - new.keys()),
            "modificados": sorted(k for k in old.keys() & new.keys() if old[k] != new[k])}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("accion", choices=["crear", "revisar"])
    p.add_argument("carpeta")
    p.add_argument("--base", default="base.json", help="guárdala fuera de la carpeta vigilada")
    a = p.parse_args()
    if not Path(a.carpeta).is_dir():
        sys.exit("La carpeta no existe")
    now = snapshot(a.carpeta)
    if a.accion == "crear":
        Path(a.base).write_text(json.dumps(now, indent=2))
        print(f"Base creada con {len(now)} ficheros")
        return
    diff = compare(json.loads(Path(a.base).read_text()), now)
    for kind, files in diff.items():
        for f in files:
            print(f"{kind}: {f!r}")
    sys.exit(1 if any(diff.values()) else 0)


if __name__ == "__main__":
    main()
