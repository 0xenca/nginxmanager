"""Analíticas precalculadas: resúmenes de access.log por minuto en SQLite.

Cada línea del log se lee una sola vez. Se guarda un resumen por minuto y, cuando se
cierra un periodo, se consolida en otros de 30 min, 3 h y 1 día. Una consulta suma los
resúmenes más grandes que caben en su rango en vez de releer los logs.

stats.db es solo una caché: si se borra, se reconstruye a partir de los logs.
"""
import collections
import functools
import gzip
import hashlib
import heapq
import json
import logging
import os
import sqlite3
import threading
import time
import zlib

from . import config, logs

log = logging.getLogger("nginxpanel")

DB_PATH = config.DATA_DIR / "stats.db"
VERSION = 1                                # al cambiar el formato, subirlo: se reconstruye
RETENTION = 30 * 86400                     # como la rotación de logs (install.sh)
LEVELS = (60, 1800, 3 * 3600, 86400)       # cada uno múltiplo del anterior
BATCH = 32 * 1024 * 1024                   # bytes de log por transacción
SYNC_EVERY = 60
PENDING_MIN = 1024 * 1024                  # por debajo no se avisa de datos pendientes

# Máximo de claves por host al consolidar: un escáner genera rutas y UA sin límite.
CAPS = {"ip": 200000, "p": 5000, "ua": 2000, "e": 2000}
# ip, rutas, UA, estados, métodos, caché, WAF, rutas con 5xx, clases (sin WAF), histograma de ms
COUNTERS = ("ip", "p", "ua", "st", "m", "c", "w", "e", "cl", "rt")

SCHEMA = """
CREATE TABLE IF NOT EXISTS chunks (
    lvl INTEGER NOT NULL, t INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (lvl, t)
);
CREATE TABLE IF NOT EXISTS files (fp TEXT PRIMARY KEY, pos INTEGER NOT NULL, seen REAL NOT NULL);
"""

_lock = threading.Lock()


# ---------------- almacenamiento ----------------

def _connect():
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        if conn.execute("PRAGMA user_version").fetchone()[0] != VERSION:
            conn.executescript("BEGIN IMMEDIATE; DROP TABLE IF EXISTS chunks; DROP TABLE IF EXISTS files;"
                               + SCHEMA + f"PRAGMA user_version={VERSION}; COMMIT;")
    except BaseException:
        conn.close()
        raise
    return conn


def _pack(groups):
    return zlib.compress(json.dumps(groups, separators=(",", ":")).encode(), 3)


def _unpack(blob):
    return json.loads(zlib.decompress(blob))


def _new():
    g = {k: {} for k in COUNTERS}
    g.update(n=0, b=0, rs=0.0)
    return g


def _merge(dst, src):
    for k in ("n", "b", "rs"):
        dst[k] += src[k]
    for k in COUNTERS:
        d = dst[k]
        if not d:
            d.update(src[k])
            continue
        get = d.get
        for key, v in src[k].items():
            d[key] = get(key, 0) + v


def _merge_groups(dst, src):
    for key, g in src.items():
        if key not in dst:
            dst[key] = _new()
        _merge(dst[key], g)


# ---------------- lectura incremental de los logs ----------------

@functools.lru_cache(maxsize=4096)
def _minute(s):
    return int(logs._ts(s) // 60) * 60


def _ms(rt):
    """Milisegundos con 3 cifras significativas: histograma compacto, error < 0,5 %."""
    ms = round(rt * 1000)
    if ms < 1000:
        return str(ms)
    return str(round(ms, 3 - len(str(ms))))


def _aggregate(data, cutoff):
    """Resume un bloque de líneas: {minuto: {"hid\\thost": contadores}}."""
    out = {}
    for line in data.decode("utf-8", "replace").split("\n"):
        if not line.startswith("{"):
            continue
        try:
            e = json.loads(line)
            t = _minute(e.get("time"))
            st = int(e.get("status") or 0)
            size = int(e.get("bytes") or 0)
        except (ValueError, TypeError):
            continue
        if t < cutoff:
            continue
        try:
            rt = max(0.0, float(e.get("rt") or 0))
        except ValueError:
            rt = 0.0
        host = str(e.get("host", "?"))
        groups = out.setdefault(t, {})
        gkey = f"{e.get('hid', '')}\t{host}"
        g = groups.get(gkey)
        if g is None:
            g = groups[gkey] = _new()
        g["n"] += 1
        g["b"] += size
        g["rs"] += rt
        path = str(e.get("uri", "")).split("?", 1)[0][:200]
        items = [("ip", str(e.get("ip", "?"))), ("p", path), ("ua", str(e.get("ua", ""))[:160]),
                 ("st", str(st)), ("m", str(e.get("method", "?"))), ("rt", _ms(rt))]
        items.append(("w", str(e["waf"])) if e.get("waf") else ("cl", str(st // 100)))
        if e.get("cache"):
            items.append(("c", str(e["cache"])))
        if st >= 500:
            items.append(("e", host + path))
        for k, key in items:
            d = g[k]
            d[key] = d.get(key, 0) + 1
    return out


def _open(p):
    return gzip.open(p, "rb") if p.suffix == ".gz" else open(p, "rb")


def _scan(conn, cutoff):
    """Ficheros con datos sin leer, del más nuevo al más antiguo: [(ruta, huella, bytes)].

    La huella es la primera línea: identifica el log aunque logrotate lo renombre o comprima.
    """
    known = dict(conn.execute("SELECT fp, pos FROM files"))
    out, seen = [], set()
    try:
        files = logs.log_files("access")[::-1]
    except OSError:                        # rotación en curso; en la próxima pasada
        return []
    for p in files:
        try:
            st = p.stat()
            if not st.st_size or st.st_mtime < cutoff:
                continue
            with _open(p) as fh:
                first = fh.readline(1 << 20)
            if not first.endswith(b"\n"):
                continue
            size = st.st_size
            if p.suffix == ".gz":          # el tamaño original (mod 2^32) va al final del .gz
                with open(p, "rb") as fh:
                    fh.seek(-4, os.SEEK_END)
                    size = int.from_bytes(fh.read(4), "little")
        except (OSError, EOFError, zlib.error):
            continue
        fp = hashlib.sha256(first).hexdigest()
        if fp in seen:                     # .N y .N.gz conviven mientras logrotate comprime
            continue
        seen.add(fp)
        left = size - known.get(fp, 0)
        if p.suffix == ".gz":
            left %= 1 << 32
        if left > 0:
            out.append((p, fp, left))
    return out


def _ingest(conn, p, fp, cutoff):
    """Lee el siguiente bloque de un fichero. Los resúmenes y la posición se guardan en la
    misma transacción: nada se cuenta dos veces aunque el proceso muera a mitad."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute("SELECT pos FROM files WHERE fp=?", (fp,)).fetchone()
        pos = row[0] if row else 0
        with _open(p) as fh:
            if hashlib.sha256(fh.readline(1 << 20)).hexdigest() != fp:
                conn.execute("ROLLBACK")   # ha rotado entre medias
                return False
            fh.seek(pos)
            data = fh.read(BATCH)
        eof = len(data) < BATCH
        if not (eof and p.suffix == ".gz"):          # la última línea puede estar a medias
            data = data[:data.rfind(b"\n") + 1]
        if not data:
            conn.execute("ROLLBACK")
            return False
        parents = set()
        for t, groups in _aggregate(data, cutoff).items():
            old = conn.execute("SELECT data FROM chunks WHERE lvl=60 AND t=?", (t,)).fetchone()
            if old:
                merged = _unpack(old[0])
                _merge_groups(merged, groups)
                groups = merged
            conn.execute("INSERT OR REPLACE INTO chunks VALUES (60, ?, ?)", (t, _pack(groups)))
            parents.update((lvl, t - t % lvl) for lvl in LEVELS[1:])
        # Los consolidados que contenían esos minutos ya no valen; _rollup los rehace.
        conn.executemany("DELETE FROM chunks WHERE lvl=? AND t=?", parents)
        conn.execute("INSERT OR REPLACE INTO files VALUES (?,?,?)", (fp, pos + len(data), time.time()))
        conn.execute("COMMIT")
        return True
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def _rollup(conn, cutoff):
    """Consolida los periodos ya cerrados que aún no tienen resumen."""
    last = conn.execute("SELECT MAX(t) FROM chunks WHERE lvl=60").fetchone()[0] or 0
    for child, lvl in zip(LEVELS, LEVELS[1:]):
        todo = conn.execute(
            "SELECT DISTINCT t - t % ? AS p FROM chunks WHERE lvl=? EXCEPT SELECT t FROM chunks WHERE lvl=?",
            (lvl, child, lvl)).fetchall()
        for (t,) in todo:
            if t < cutoff or t + lvl > last:
                continue
            conn.execute("BEGIN IMMEDIATE")
            try:
                groups = {}
                for (blob,) in conn.execute("SELECT data FROM chunks WHERE lvl=? AND t>=? AND t<?",
                                            (child, t, t + lvl)):
                    _merge_groups(groups, _unpack(blob))
                for g in groups.values():
                    for k, cap in CAPS.items():
                        if len(g[k]) > cap:
                            g[k] = dict(heapq.nlargest(cap, g[k].items(), key=lambda kv: kv[1]))
                conn.execute("INSERT OR REPLACE INTO chunks VALUES (?,?,?)", (lvl, t, _pack(groups)))
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise


def sync(budget=None):
    """Incorpora lo nuevo de los logs. 'budget': segundos máximos (None = hasta terminar)."""
    start = time.monotonic()
    if not _lock.acquire(timeout=-1 if budget is None else 1):
        return                             # otra pasada en curso
    try:
        conn = _connect()
        try:
            cutoff = time.time() - RETENTION
            stuck = set()                  # sin avance (p. ej. última línea a medias)
            while True:
                pending = [x for x in _scan(conn, cutoff) if x[1] not in stuck]
                if not pending:
                    break
                p, fp, _ = pending[0]
                try:
                    if not _ingest(conn, p, fp, cutoff):
                        stuck.add(fp)
                except (OSError, EOFError, zlib.error) as e:
                    log.warning("Analíticas: no se puede leer %s: %s", p.name, e)
                    stuck.add(fp)
                if budget is not None and time.monotonic() - start > budget:
                    return                 # el hilo de fondo sigue con el resto
            if budget is None:
                conn.execute("DELETE FROM chunks WHERE t < ?", (cutoff,))
                conn.execute("DELETE FROM files WHERE seen < ?", (cutoff - 10 * 86400,))
                _rollup(conn, cutoff)
        finally:
            conn.close()
    finally:
        _lock.release()


def start_worker():
    def loop():
        while True:
            try:
                sync()
            except sqlite3.OperationalError as e:      # bloqueada, disco lleno…
                log.warning("Analíticas: %s", e)
            except sqlite3.DatabaseError as e:
                log.warning("Analíticas: %s; se reconstruyen desde los logs", e)
                for suffix in ("", "-wal", "-shm"):
                    try:
                        os.unlink(f"{DB_PATH}{suffix}")
                    except OSError:
                        pass
            except Exception:  # noqa: BLE001
                log.exception("Analíticas: error al leer los logs")
            time.sleep(SYNC_EVERY)
    threading.Thread(target=loop, name="stats", daemon=True).start()


# ---------------- consulta ----------------

RANGES = {"1h": 3600, "6h": 6 * 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}


def _bucket_size(span):
    """Tamaño de cada punto de la gráfica: siempre uno de LEVELS."""
    if span <= 3 * 3600:
        return 60
    if span <= 26 * 3600:
        return 1800
    if span <= 8 * 86400:
        return 3 * 3600
    return 86400


def _select(conn, t0, t1, max_lvl):
    """Resúmenes que cubren [t0, t1] sin solaparse, con la mayor granularidad posible."""
    lo, hi = int(t0 // 60) * 60, int(t1 // 60) * 60 + 60
    conn.execute("BEGIN")                  # misma foto para el índice y los datos
    try:
        taken = set()
        for lvl in reversed([x for x in LEVELS if x <= max_lvl]):
            bigger = [x for x in LEVELS if lvl < x <= max_lvl]
            for (t,) in conn.execute("SELECT t FROM chunks WHERE lvl=? AND t>=? AND t<=?",
                                     (lvl, lo, hi - lvl)).fetchall():
                if any((b, t - t % b) in taken for b in bigger):
                    continue
                taken.add((lvl, t))
                blob = conn.execute("SELECT data FROM chunks WHERE lvl=? AND t=?", (lvl, t)).fetchone()[0]
                yield t, _unpack(blob)
    finally:
        conn.execute("COMMIT")


def analytics(rng="24h", host="", from_s=None, to_s=None, hids=None):
    now = time.time()
    if from_s or to_s:
        t0 = logs.parse_dt(from_s) or now - 86400
        t1 = logs.parse_dt(to_s) or now
    else:
        t1 = now
        t0 = now - RANGES.get(rng, 86400)
    bsize = _bucket_size(max(60, t1 - t0))
    start = int(t0 // bsize) * bsize
    nb = max(1, int((t1 - start) // bsize) + 1)
    series = {k: [0] * nb for k in ("2xx", "3xx", "4xx", "5xx", "blocked")}
    bytes_series = [0] * nb
    host = host.strip().lower()
    tot = _new()
    hosts = collections.Counter()
    pending, failed = 0, False
    try:
        sync(budget=2)
        conn = _connect()
        try:
            for t, groups in _select(conn, t0, t1, bsize):
                idx = min(nb - 1, max(0, (t - start) // bsize))
                for key, g in groups.items():
                    hid, name = key.split("\t", 1)
                    if (hids is not None and hid not in hids) or (host and host not in name.lower()):
                        continue
                    _merge(tot, g)
                    hosts[name] += g["n"]
                    bytes_series[idx] += g["b"]
                    series["blocked"][idx] += sum(g["w"].values())
                    for c, n in g["cl"].items():
                        if f"{c}xx" in series:
                            series[f"{c}xx"][idx] += n
            pending = sum(x[2] for x in _scan(conn, now - RETENTION))
        finally:
            conn.close()
    except sqlite3.Error as e:             # el resto del panel debe seguir funcionando
        log.warning("Analíticas no disponibles: %s", e)
        failed = True

    total = tot["n"]

    def top(k, n=None):
        return collections.Counter(tot[k]).most_common(n)

    p95, acc = 0, 0
    for ms, n in sorted((int(k), v) for k, v in tot["rt"].items()):
        acc += n
        p95 = ms
        if acc > int(total * 0.95):
            break
    labels = [time.strftime("%d/%m %H:%M" if bsize < 86400 else "%d/%m", time.localtime(start + i * bsize))
              for i in range(nb)]
    errors = sum(v for k, v in tot["st"].items() if int(k) >= 500)
    cache_total = sum(tot["c"].values())
    return {
        "range": rng, "from": t0, "to": t1, "bucket": bsize, "failed": failed,
        "pending": pending if pending >= PENDING_MIN else 0,
        "total": total, "unique_ips": len(tot["ip"]), "bytes": tot["b"],
        "avg_ms": round(tot["rs"] / total * 1000) if total else 0, "p95_ms": p95,
        "error_rate": round(errors / total * 100, 2) if total else 0,
        "blocked": sum(tot["w"].values()),
        "cache_hit": round(tot["c"].get("HIT", 0) / cache_total * 100, 1) if cache_total else None,
        "labels": labels, "series": series, "bytes_series": bytes_series,
        "top_ips": top("ip", 15), "top_hosts": hosts.most_common(15), "top_paths": top("p", 15),
        "top_status": [(int(k), v) for k, v in top("st", 12)],
        "top_ua": top("ua", 10), "waf": top("w"), "cache": top("c"),
        "methods": top("m"), "err_paths": top("e", 10),
    }
