# nginx-panel

Panel web (Flask, sin JS de compilación ni Docker) para administrar el nginx nativo de un servidor
Debian 13: hosts, backends, SSL, streams, WAF, caché, logs, analíticas y usuarios. Corre como root.

**Idioma:** el usuario habla español. Interfaz, comentarios, README, mensajes de error y commits, en español.

## Comandos

```bash
# Desarrollo local, sin tocar /etc ni recargar nginx
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
mkdir -p /tmp/np
export NP_DATA_DIR=/tmp/np/data NP_LOG_DIR=/tmp/np/logs NP_NGINX_DIR=/tmp/np/nginx \
       NP_ACME_ROOT=/tmp/np/acme NP_CACHE_DIR=/tmp/np/cache NP_DRY_RUN=1
echo 'contraseña-larga' | .venv/bin/python -m nginxpanel create-admin admin --password-stdin
.venv/bin/python -m nginxpanel serve --host 127.0.0.1     # http://127.0.0.1:8181

bash -n install.sh                                        # sintaxis del instalador
```

No hay suite de tests ni linter en el repositorio. Para verificar un cambio, escribe un script temporal
(fuera del repo) con las variables `NP_*` de arriba y `create_app().test_client()`; si tocas las
plantillas de nginx, pasa `nginx -t` de verdad sobre la configuración generada.

En el servidor: `sudo ./install.sh` instala y actualiza; `nginx-panel apply` regenera la configuración;
`journalctl -u nginx-panel -f` muestra el log.

## Mapa

| Fichero | Contenido |
|---|---|
| `install.sh` | Instalador/actualizador. También escribe systemd, `/etc/nginx-panel.env` y logrotate |
| `nginxpanel/__init__.py` | `create_app()`: cabeceras, redes permitidas, sesión, CSRF, arranca el hilo de `stats` |
| `nginxpanel/views.py` | Todas las rutas (blueprint `main`) |
| `nginxpanel/forms.py` | Formularios declarativos y validadores anti-inyección |
| `nginxpanel/nginx.py` | Detección del entorno, generación, aplicación con rollback, `run()` |
| `nginxpanel/db.py` | SQLite: entidades como JSON, ajustes, migraciones, auditoría |
| `nginxpanel/logs.py` | Lectura, filtros y exportación de logs (lee los ficheros en cada consulta) |
| `nginxpanel/stats.py` | Analíticas precalculadas |
| `nginxpanel/auth.py` | Permisos por área, CSRF, TOTP, bloqueo por intentos |
| `nginxpanel/certs.py`, `checks.py`, `jobs.py` | Certificados · diagnóstico de hosts · tareas en segundo plano |
| `nginxpanel/templates/nginx/*.j2` | Plantillas de la configuración de nginx |

Rutas en producción: código en `/opt/nginx-panel`, datos en `/var/lib/nginx-panel` (`panel.db`,
`stats.db`, `backups/`, `certs/`), configuración generada en `/etc/nginx/panel/`, logs en
`/var/log/nginx/panel/`. Las rutas y parámetros se definen en `config.py`.

## Reglas que no se deben romper

- **nginx nunca queda roto.** Todo cambio pasa por `nginx.apply()`: regenera todo, copia de seguridad,
  `nginx -t` y recarga; si falla, restaura. En las vistas usa `save_with_rollback` / `delete_with_apply`,
  que además deshacen el cambio en la BD.
- **Nada llega a nginx sin validador** (`v_*` en `forms.py`). El texto libre (directivas personalizadas)
  es solo para administradores.
- **Comandos externos:** con `nginx.run()` y su lista cerrada `ALLOWED_BINS`, argumentos en lista, sin shell.
- **Rutas con datos del usuario:** `config.safe_path()`. **Redirecciones:** `_local_redirect()` / `_back()`.
  Son los patrones que reconoce CodeQL; no los sustituyas por equivalentes "más simples".
- **Rutas nuevas:** decorador `@require("área", nivel)` (1 ver, 2 gestionar), `_csrf` en cada formulario POST y
  `log(...)` para auditar los cambios.
- **CSP estricta:** sin scripts ni manejadores inline; el JS va en `static/app.js`.
- **Un solo worker de gunicorn** (con hilos): hay estado e hilos en el proceso.
- **Columnas nuevas** en tablas existentes: añadirlas a `MIGRATIONS` en `db.py`.
- **Actualizar no pierde nada:** `install.sh` conserva usuarios, hosts, certificados y variables desconocidas del env.
- **Finales de línea LF** (`.gitattributes`). Con CRLF, `install.sh` falla con `set: pipefail: invalid option name`.

## Analíticas y retención

- Requisito del usuario: **los datos se conservan 30 días como máximo**. Lo cumplen dos sitios que deben
  ir a la par: logrotate en `install.sh` (`rotate 29` + el log actual, `ifempty`, `maxage 29`) y `RETENTION`
  en `stats.py`. No vuelvas a `notifempty`: contaría días con tráfico y no días reales. La auditoría no caduca.
- `stats.py` lee cada línea de `access.log*` **una sola vez** (hilo cada 60 s y también en cada visita) y guarda
  resúmenes por minuto, consolidados en 30 min, 3 h y 1 día (`LEVELS`). `_bucket_size()` debe devolver
  siempre uno de esos niveles.
- Los ficheros se identifican por el hash de su primera línea, así sobreviven a la rotación y compresión.
  Resúmenes y posición de lectura se guardan en la misma transacción.
- `stats.db` es una caché reconstruible desde los logs. Si cambias el formato de los resúmenes, sube `VERSION`.
- Si cambias `log_format panel_json` en `nginx.conf.j2`, revisa `logs.py` y `stats.py`.
- Al procesar 3 millones de peticiones en 30 días, la consulta de 30 días bajó de 26 s a 0,24 s.

## Pendiente / ideas

- La página **Logs** (`logs.search`) sigue recorriendo los ficheros: buscar en muchos días es lento.
- El instalador completo y las analíticas nuevas no se han probado aún en un Debian 13 real con nginx.

## Al terminar un cambio

Si cambia algo visible para el usuario, actualiza `README.md`; si cambia la arquitectura o una regla, este fichero.
