# 🧰 SysAdmin Toolkit

Caja de herramientas de sistemas, redes y ciberseguridad defensiva.

| Carpeta | Contenido | Tecnologías |
|---|---|---|
| [docs](docs) | Web: subredes, contraseñas, SHA-256 y JWT | HTML, CSS, JavaScript |
| [ciberseguridad](ciberseguridad) | Detector de fuerza bruta, cabeceras HTTP y OSINT propio | Python |
| [redes](redes) | Diagnóstico por capas y chuleta | Bash |
| [sistemas](sistemas) | Informe de salud de un servidor | Bash |
| [bbdd](bbdd) | Inventario e incidencias | MySQL |

## Uso rápido
```bash
python3 ciberseguridad/analizar_auth.py ciberseguridad/ejemplo-auth.log
python3 ciberseguridad/cabeceras.py https://tu-web
bash redes/diagnostico.sh
bash sistemas/salud.sh 80
python3 -m http.server -d docs 8000   # web en http://localhost:8000
```

> Usa las herramientas solo en sistemas propios o con autorización.
