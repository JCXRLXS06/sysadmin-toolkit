#!/usr/bin/env python3
"""Blue team: detecta fuerza bruta por SSH en un auth.log."""
import argparse
import re
from collections import Counter, defaultdict

FAIL = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port")


def analyze(lines):
    hits, users = Counter(), defaultdict(set)
    for line in lines:
        m = FAIL.search(line)
        if m:
            user, ip = m.groups()
            hits[ip] += 1
            users[ip].add(user)
    return hits, users


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("log")
    p.add_argument("--umbral", type=int, default=5)
    a = p.parse_args()
    with open(a.log, errors="replace") as f:
        hits, users = analyze(f)
    for ip, n in hits.most_common():
        if n >= a.umbral:
            print(f"{ip}: {n} fallos, usuarios probados: {', '.join(sorted(users[ip]))}")


if __name__ == "__main__":
    main()
