#!/usr/bin/env bash
# Diagnóstico rápido por capas: interfaz, puerta de enlace, Internet y DNS.
set -uo pipefail
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then echo "✅ $name"; else echo "❌ $name"; fi; }
gw=$(ip route 2>/dev/null | awk '/^default/{print $3; exit}')
check "Interfaz activa" sh -c 'ip -br link | grep -v "^lo" | grep -q UP'
check "Puerta de enlace ${gw:-no encontrada}" ping -c1 -W2 "${gw:-0.0.0.1}"
check "Salida a Internet" ping -c1 -W2 1.1.1.1
check "Resolución DNS" getent hosts github.com
