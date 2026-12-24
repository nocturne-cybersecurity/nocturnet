"""Persistencia en SQLite (eventos, alertas, escaneos, bloqueos y configuración)."""

import json
import os
import sqlite3
import threading

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_RUTA_ENV = os.environ.get("NOCTURNET_DB")
RUTA_DB = _RUTA_ENV or os.path.join(RAIZ, "data", "nocturnet.db")
RUTA_ALTERNATIVA = os.path.join(
    os.path.expanduser("~"), ".local", "share", "nocturnet", "nocturnet.db")

_lock = threading.RLock()
_conn = None


def _crear_tablas(conn):
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS eventos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL NOT NULL,
        hora TEXT NOT NULL,
        tipo TEXT NOT NULL,
        severidad TEXT NOT NULL,
        titulo TEXT NOT NULL,
        mensaje TEXT,
        ip TEXT,
        puerto INTEGER,
        servicio TEXT,
        detalles TEXT,
        job_id INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_eventos_ts ON eventos(ts);
    CREATE INDEX IF NOT EXISTS idx_eventos_tipo ON eventos(tipo);
    CREATE INDEX IF NOT EXISTS idx_eventos_ip ON eventos(ip);

    CREATE TABLE IF NOT EXISTS alertas (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL NOT NULL,
        hora TEXT NOT NULL,
        tipo TEXT NOT NULL,
        severidad TEXT NOT NULL,
        titulo TEXT NOT NULL,
        descripcion TEXT,
        ip TEXT,
        puerto INTEGER,
        servicio TEXT,
        estado TEXT NOT NULL DEFAULT 'activa',
        repeticiones INTEGER NOT NULL DEFAULT 1,
        detalles TEXT,
        resuelta_ts REAL,
        ultima_ts REAL
    );
    CREATE INDEX IF NOT EXISTS idx_alertas_estado ON alertas(estado);
    CREATE INDEX IF NOT EXISTS idx_alertas_ts ON alertas(ts);

    CREATE TABLE IF NOT EXISTS escaneos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tipo TEXT NOT NULL,
        objetivo TEXT NOT NULL,
        puertos TEXT NOT NULL,
        estado TEXT NOT NULL,
        inicio REAL NOT NULL,
        hora TEXT NOT NULL,
        fin REAL,
        duracion REAL,
        abiertos TEXT,
        total_abiertos INTEGER NOT NULL DEFAULT 0,
        error TEXT,
        mensaje TEXT
    );

    CREATE TABLE IF NOT EXISTS bloqueos (
        ip TEXT PRIMARY KEY,
        motivo TEXT,
        ts REAL,
        hora TEXT,
        hasta REAL,
        origen TEXT,
        intentos INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS config (
        clave TEXT PRIMARY KEY,
        valor TEXT
    );

    CREATE TABLE IF NOT EXISTS auditoria (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL NOT NULL,
        hora TEXT NOT NULL,
        accion TEXT NOT NULL,
        etapa TEXT NOT NULL,
        protocolo TEXT,
        ip_origen TEXT,
        puerto_origen INTEGER,
        ip_destino TEXT,
        puerto_destino INTEGER,
        zona_origen TEXT,
        zona_destino TEXT,
        aplicacion TEXT,
        dominio TEXT,
        regla TEXT,
        motivo TEXT,
        severidad TEXT,
        longitud INTEGER,
        detalles TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_auditoria_ts ON auditoria(ts);
    CREATE INDEX IF NOT EXISTS idx_auditoria_accion ON auditoria(accion);
    CREATE INDEX IF NOT EXISTS idx_auditoria_etapa ON auditoria(etapa);
    """)
    # Migración para bases de datos creadas antes de añadir job_id
    columnas = {fila["name"] for fila in conn.execute("PRAGMA table_info(eventos)")}
    if "job_id" not in columnas:
        conn.execute("ALTER TABLE eventos ADD COLUMN job_id INTEGER")
    # Limpieza de falsos positivos históricos: el tráfico loopback es local y
    # no debe aparecer como ataque ni como alerta.
    condicion = ("(ip LIKE '127.%' OR ip IN ('::1', 'localhost', "
                 "'::ffff:127.0.0.1'))")
    conn.execute(
        f"DELETE FROM alertas WHERE {condicion} "
        "AND tipo IN ('nmap', 'escaneo', 'hack', 'bot')")
    conn.execute(
        f"DELETE FROM eventos WHERE {condicion} "
        "AND tipo IN ('nmap', 'escaneo', 'hack', 'bot')")
    conn.commit()


def _abrir(ruta):
    directorio = os.path.dirname(ruta)
    if directorio:
        os.makedirs(directorio, exist_ok=True)
    conn = sqlite3.connect(ruta, check_same_thread=False, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    _crear_tablas(conn)
    return conn


def conexion():
    global _conn, RUTA_DB
    with _lock:
        if _conn is None:
            try:
                _conn = _abrir(RUTA_DB)
            except sqlite3.OperationalError:
                if _RUTA_ENV or RUTA_DB == RUTA_ALTERNATIVA:
                    raise
                # La ruta del proyecto puede no ser escribible (p. ej. la creó
                # root). Se usa una ubicación del usuario para no perder datos.
                _conn = _abrir(RUTA_ALTERNATIVA)
                RUTA_DB = RUTA_ALTERNATIVA
        return _conn


def insertar(sql, params=()):
    with _lock:
        conn = conexion()
        cur = conn.execute(sql, params)
        conn.commit()
        return cur.lastrowid


def ejecutar(sql, params=()):
    with _lock:
        conn = conexion()
        cur = conn.execute(sql, params)
        conn.commit()
        return cur.rowcount


def executemany(sql, seq):
    with _lock:
        conn = conexion()
        cur = conn.executemany(sql, seq)
        conn.commit()
        return cur.rowcount


def consultar(sql, params=()):
    with _lock:
        conn = conexion()
        filas = conn.execute(sql, params).fetchall()
        return [dict(f) for f in filas]


def consultar_uno(sql, params=()):
    with _lock:
        conn = conexion()
        fila = conn.execute(sql, params).fetchone()
        return dict(fila) if fila else None


def json_a_texto(valor):
    try:
        return json.dumps(valor or {}, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return "{}"


def texto_a_json(texto):
    if not texto:
        return {}
    try:
        dato = json.loads(texto)
        return dato if isinstance(dato, dict) else {}
    except (TypeError, ValueError):
        return {}


def obtener_config(clave, defecto=None):
    fila = consultar_uno("SELECT valor FROM config WHERE clave = ?", (clave,))
    if fila is None or fila["valor"] is None:
        return defecto
    return fila["valor"]


def guardar_config(clave, valor):
    ejecutar(
        "INSERT INTO config (clave, valor) VALUES (?, ?) "
        "ON CONFLICT(clave) DO UPDATE SET valor = excluded.valor",
        (clave, str(valor)),
    )


def info():
    """Información básica del almacenamiento para mostrarla en el panel."""
    with _lock:
        conexion()
        tamano = 0
        for sufijo in ("", "-wal", "-shm"):
            try:
                tamano += os.path.getsize(RUTA_DB + sufijo)
            except OSError:
                pass
        eventos = consultar_uno("SELECT COUNT(*) AS n FROM eventos")["n"]
        alertas = consultar_uno("SELECT COUNT(*) AS n FROM alertas")["n"]
        escaneos = consultar_uno("SELECT COUNT(*) AS n FROM escaneos")["n"]
        return {
            "motor": "SQLite",
            "ruta": RUTA_DB,
            "tamano_bytes": tamano,
            "eventos": eventos,
            "alertas": alertas,
            "escaneos": escaneos,
        }
