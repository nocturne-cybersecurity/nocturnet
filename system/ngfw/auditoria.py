"""Registro y auditoría del tráfico permitido y bloqueado por el NGFW."""

import csv
import io
import json
import threading
import time

from system import db
from system.util import hora_texto

MAX_REGISTROS = 20000
_PRUNE_CADA = 250

_lock = threading.RLock()
_insertados = 0


def _limpiar_antiguos():
    try:
        db.ejecutar(
            "DELETE FROM auditoria WHERE id NOT IN "
            "(SELECT id FROM auditoria ORDER BY id DESC LIMIT ?)",
            (MAX_REGISTROS,))
    except Exception:
        pass


def registrar(accion, etapa, protocolo=None, ip_origen=None, puerto_origen=None,
              ip_destino=None, puerto_destino=None, zona_origen=None,
              zona_destino=None, aplicacion=None, dominio=None, regla=None,
              motivo=None, severidad="info", longitud=None, detalles=None):
    """Guarda una decisión de tráfico (permitido o bloqueado) en SQLite."""
    global _insertados
    ahora = time.time()
    try:
        puerto_origen = int(puerto_origen) if puerto_origen is not None else None
    except (TypeError, ValueError):
        puerto_origen = None
    try:
        puerto_destino = int(puerto_destino) if puerto_destino is not None else None
    except (TypeError, ValueError):
        puerto_destino = None
    try:
        longitud = int(longitud) if longitud is not None else None
    except (TypeError, ValueError):
        longitud = None
    texto_detalles = json.dumps(detalles or {}, ensure_ascii=False,
                                 separators=(",", ":"))
    with _lock:
        try:
            db.insertar(
                "INSERT INTO auditoria (ts, hora, accion, etapa, protocolo, "
                "ip_origen, puerto_origen, ip_destino, puerto_destino, "
                "zona_origen, zona_destino, aplicacion, dominio, regla, motivo, "
                "severidad, longitud, detalles) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (ahora, hora_texto(ahora), str(accion), str(etapa),
                 str(protocolo) if protocolo else None, ip_origen,
                 puerto_origen, ip_destino, puerto_destino, zona_origen,
                 zona_destino, aplicacion, dominio, regla, motivo,
                 severidad or "info", longitud, texto_detalles),
            )
        except Exception:
            return None
        _insertados += 1
        if _insertados % _PRUNE_CADA == 0:
            _limpiar_antiguos()
    return True


def _fila_a_dict(fila):
    item = dict(fila)
    try:
        item["detalles"] = json.loads(item.get("detalles") or "{}")
    except (TypeError, ValueError):
        item["detalles"] = {}
    return item


def _where(accion=None, etapa=None, q=None):
    where = []
    params = []
    if accion:
        where.append("accion = ?")
        params.append(str(accion).lower())
    if etapa:
        where.append("etapa = ?")
        params.append(str(etapa).lower())
    if q:
        like = f"%{q}%"
        where.append(
            "(ip_origen LIKE ? OR ip_destino LIKE ? OR dominio LIKE ? OR "
            "aplicacion LIKE ? OR motivo LIKE ? OR regla LIKE ?)")
        params.extend([like] * 6)
    return ((" WHERE " + " AND ".join(where)) if where else ""), params


def listar(accion=None, etapa=None, q=None, limite=100, offset=0):
    limite = max(1, min(int(limite or 100), 1000))
    offset = max(0, int(offset or 0))
    clausula, params = _where(accion, etapa, q)
    with _lock:
        try:
            total = db.consultar_uno(
                f"SELECT COUNT(*) AS n FROM auditoria{clausula}", tuple(params))["n"]
            filas = db.consultar(
                f"SELECT * FROM auditoria{clausula} ORDER BY id DESC LIMIT ? OFFSET ?",
                tuple(params) + (limite, offset))
        except Exception:
            total = 0
            filas = []
    return {
        "items": [_fila_a_dict(f) for f in filas],
        "total": total,
        "limite": limite,
        "offset": offset,
    }


def estadisticas():
    with _lock:
        try:
            total = db.consultar_uno("SELECT COUNT(*) AS n FROM auditoria")["n"]
            por_accion = {
                f["accion"]: f["n"] for f in db.consultar(
                    "SELECT accion, COUNT(*) AS n FROM auditoria GROUP BY accion")}
            por_etapa = {
                f["etapa"]: f["n"] for f in db.consultar(
                    "SELECT etapa, COUNT(*) AS n FROM auditoria GROUP BY etapa")}
        except Exception:
            total = 0
            por_accion = {}
            por_etapa = {}
        return {
            "total": total,
            "permitidos": por_accion.get("permitir", 0),
            "bloqueados": por_accion.get("bloquear", 0),
            "por_accion": por_accion,
            "por_etapa": por_etapa,
            "maximo": MAX_REGISTROS,
        }


def exportar_csv(accion=None, etapa=None, q=None, limite=10000):
    clausula, params = _where(accion, etapa, q)
    with _lock:
        try:
            filas = db.consultar(
                f"SELECT * FROM auditoria{clausula} ORDER BY id DESC LIMIT ?",
                tuple(params) + (min(int(limite or 10000), MAX_REGISTROS),))
        except Exception:
            filas = []
    salida = io.StringIO()
    campos = [
        "id", "hora", "accion", "etapa", "protocolo", "ip_origen",
        "puerto_origen", "ip_destino", "puerto_destino", "zona_origen",
        "zona_destino", "aplicacion", "dominio", "regla", "motivo",
        "severidad", "longitud", "detalles",
    ]
    escritor = csv.DictWriter(salida, fieldnames=campos, extrasaction="ignore")
    escritor.writeheader()
    for fila in reversed(filas):
        item = dict(fila)
        item["hora"] = time.strftime(
            "%Y-%m-%d %H:%M:%S", time.localtime(item.get("ts") or time.time()))
        escritor.writerow({k: ("" if item.get(k) is None else item.get(k))
                           for k in campos})
    return salida.getvalue()


def limpiar():
    with _lock:
        try:
            db.ejecutar("DELETE FROM auditoria")
        except Exception:
            pass
        return True
