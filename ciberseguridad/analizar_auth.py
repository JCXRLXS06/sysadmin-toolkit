#!/usr/bin/env python3
"""Detecta fuerza bruta por SSH y accesos logrados tras ella (MITRE ATT&CK T1110)."""
import argparse
import json
import re

EVENT = re.compile(r"sshd(?:-session)?\[\d+\]: (Failed|Accepted) (?:password|publickey) for "
                   r"(?:invalid user )?(.*) from (\S+) port \d+ ssh2")


def analyze(lines, umbral=5):
    ips = {}
    for line in lines:
        m = EVENT.search(line)
        if not m:
            continue
        result, user, ip = m.groups()
        d = ips.setdefault(ip, {"fallos": 0, "usuarios": set(), "acceso": None})
        if result == "Failed":
            d["fallos"] += 1
            d["usuarios"].add(user)
        elif d["fallos"] >= umbral:
            d["acceso"] = user
    return [{"ip": ip, "severidad": "CRÍTICA" if d["acceso"] else "MEDIA", "fallos": d["fallos"],
             "usuarios": sorted(d["usuarios"]), "acceso_con": d["acceso"]}
            for ip, d in sorted(ips.items(), key=lambda x: -x[1]["fallos"]) if d["fallos"] >= umbral]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("log")
    p.add_argument("--umbral", type=int, default=5)
    p.add_argument("--json", action="store_true", help="salida para SIEM o n8n")
    a = p.parse_args()
    with open(a.log, errors="replace") as f:
        alerts = analyze(f, a.umbral)
    if a.json:
        print(json.dumps(alerts, ensure_ascii=False, indent=2))
        return
    for x in alerts:
        print(f"[{x['severidad']}] {x['ip']}: {x['fallos']} fallos ({', '.join(x['usuarios'])})")
        if x["acceso_con"]:
            print(f"    ⚠️ Acceso conseguido como {x['acceso_con']}: investiga ya.")


if __name__ == "__main__":
    main()
