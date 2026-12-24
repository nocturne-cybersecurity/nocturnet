"""Construcción de las respuestas JSON que consume el dashboard web."""

import time

from services.servicios import SERVICIOS_SIMULADOS
from system import db, discord, firewall, protection, scan
from system import servidor as servidor_senuelo
from system.logs import registro
from system.ngfw import auditoria as ngfw_auditoria
from system.ngfw import motor as ngfw_motor
from system.util import es_ip_local


def payload_estado():
    est = registro.estadisticas()
    ct = est["conteo_tipos"]
    prot = protection.estado()
    srv = servidor_senuelo.estado_servidor()
    try:
        almacenamiento = db.info()
    except Exception:
        almacenamiento = {"motor": "SQLite", "ruta": "", "tamano_bytes": 0,
                           "eventos": 0, "alertas": 0, "escaneos": 0}
    bloqueadas = {b["ip"] for b in prot["bloqueos"]}
    for item in est["top_ips"]:
        item["bloqueada"] = item["ip"] in bloqueadas
        item["local"] = es_ip_local(item["ip"])
    escaneos_detectados, _ = registro.buscar_eventos(
        tipo=("escaneo", "nmap"), solo_detectados=True, limite=200)
    alertas_activas_recientes, _ = registro.buscar_alertas(
        estado="activa", limite=6)
    return {
        "ok": True,
        "ts": time.time(),
        "resumen": {
            "total_eventos": est["total_eventos"],
            "alertas_activas": est["alertas_activas"],
            "alertas_totales": est["alertas_totales"],
            "escaneos": est["escaneos_detectados"],
            "escaneos_nmap": est["nmap_detectados"],
            "escaneos_generales": est["escaneos_detectados"] - est["nmap_detectados"],
            "bots": ct.get("bot", 0),
            "hackeos": ct.get("hack", 0),
            "conexiones": ct.get("conexion", 0),
            "respuestas": ct.get("respuesta", 0),
            "bloqueos_activos": prot["total_bloqueados"],
            "ips_unicas": est["ips_unicas"],
            "puertos_unicos": est["puertos_unicos"],
            "puertos_senuelo_activos": srv.get("puertos_activos", 0),
            "puertos_senuelo_totales": len(SERVICIOS_SIMULADOS),
            "uptime": est["uptime"],
        },
        "estadisticas": est,
        "alertas_resumen": registro.resumen_alertas(),
        "conteo_severidad": registro.conteo_severidad_alertas(),
        "proteccion": prot,
        "firewall": firewall.estado(),
        "servidor": srv,
        "discord": discord.estado(),
        "ngfw": ngfw_motor.estado(),
        "almacenamiento": almacenamiento,
        "serie": registro.serie_temporal(),
        "eventos": registro.listar_eventos(limite=120),
        "alertas": registro.listar_alertas(limite=80),
        "alertas_activas_recientes": alertas_activas_recientes,
        "escaneos": scan.listar_escaneos(limite=25),
        "escaneos_detectados": escaneos_detectados,
    }


def payload_auditoria(accion=None, etapa=None, q=None, limite=100, offset=0):
    res = ngfw_auditoria.listar(
        accion=accion, etapa=etapa, q=q, limite=limite, offset=offset)
    return {
        "ok": True,
        "auditoria": res["items"],
        "total": res["total"],
        "limite": res["limite"],
        "offset": res["offset"],
    }


def payload_eventos(tipo=None, severidad=None, ip=None, q=None, limite=100,
                    offset=0, solo_detectados=False):
    eventos, total = registro.buscar_eventos(
        tipo=tipo, severidad=severidad, ip=ip, q=q,
        limite=limite, offset=offset, solo_detectados=solo_detectados)
    return {
        "ok": True,
        "eventos": eventos,
        "total": total,
        "limite": limite,
        "offset": offset,
    }


def payload_alertas(estado=None, severidad=None, q=None, limite=100, offset=0):
    alertas, total = registro.buscar_alertas(
        estado=estado, severidad=severidad, q=q,
        limite=limite, offset=offset)
    return {
        "ok": True,
        "alertas": alertas,
        "total": total,
        "limite": limite,
        "offset": offset,
    }
