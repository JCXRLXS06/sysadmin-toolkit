#!/usr/bin/env bash
# Informe de salud de un servidor Linux. Avisa si un disco supera el umbral.
set -uo pipefail
limit=${1:-85}
echo "== $(hostname) - $(date '+%F %T')"
uptime
echo "== Memoria"; free -h
echo "== Disco"
df -P -x tmpfs -x devtmpfs | awk -v l="$limit" 'NR>1 {u=$5+0; printf "%s %s%s\n", $6, $5, (u>=l ? "  <-- REVISAR" : "")}'
echo "== Procesos que más memoria usan"
ps -eo pid,comm,%mem --sort=-%mem | head -6
