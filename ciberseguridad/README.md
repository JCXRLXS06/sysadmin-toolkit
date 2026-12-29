# 🛡️ Mini SOC (Blue Team)

| Herramienta | Detecta | MITRE ATT&CK |
|---|---|---|
| `analizar_auth.py` | Fuerza bruta SSH y si llegó a entrar | [T1110](https://attack.mitre.org/techniques/T1110/) |
| `detectar_web.py` | SQLi, XSS, path traversal y búsqueda de secretos | [T1190](https://attack.mitre.org/techniques/T1190/) |
| `integridad.py` | Ficheros creados, borrados o modificados | Detección de cambios |
| `cabeceras.py` | Cabeceras de seguridad ausentes | Hardening |

```bash
python3 analizar_auth.py muestras/auth.log
python3 detectar_web.py muestras/access.log
python3 integridad.py crear /var/www --base ~/base.json
python3 integridad.py revisar /var/www --base ~/base.json
python3 -m unittest discover tests
```

Las reglas son didácticas: puede haber falsos positivos y ataques que se escapen.
Las muestras usan direcciones reservadas para documentación.

## Severidad en el Mini SOC web
| Nivel | Significado |
|---|---|
| CRÍTICA | Fuerza bruta seguida de un acceso conseguido |
| ALTA | Ataque web que recibió respuesta 2xx: hay que comprobar si funcionó |
| MEDIA | Intento sin éxito aparente (bloqueado, redirigido, error o solo fallos SSH) |
