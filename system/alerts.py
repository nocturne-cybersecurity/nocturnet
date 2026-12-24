"""Gestión de alertas de seguridad con deduplicación y respuesta automática."""

import time

from system import discord
from system.logs import registro

VENTANA_DEDUP = 45.0  # segundos para agrupar alertas idénticas


def crear_alerta(tipo, severidad, titulo, descripcion="", ip=None, puerto=None,
                 detalles=None, auto=True):
    """Crea una alerta (o incrementa las repeticiones de una reciente)."""
    ahora = time.time()
    # Deduplicar alertas activas idénticas del mismo origen consultando SQLite,
    # de modo que funcione también con cientos de alertas simultáneas.
    existente = registro.buscar_alerta_activa(
        tipo, titulo, ip, puerto, ahora - VENTANA_DEDUP)
    if existente:
        actualizada = registro.actualizar_alerta(
            existente["id"],
            repeticiones=existente.get("repeticiones", 1) + 1,
            ultima_ts=ahora,
        )
        return actualizada

    alerta = registro.crear_alerta(tipo, severidad, titulo, descripcion, ip,
                                   puerto, detalles)
    if auto and severidad in ("alta", "critica"):
        from system import answer
        answer.responder_a_alerta(alerta)
    # Notificaciones a Discord (no bloqueante) y contadores del módulo IPS.
    try:
        discord.notificar_alerta(alerta)
    except Exception:
        pass
    try:
        from system.ngfw import ips
        ips.registrar_deteccion(alerta)
    except Exception:
        pass
    return alerta


def resolver_alerta(alerta_id):
    return registro.resolver_alerta(alerta_id)


def resolver_todas():
    return registro.resolver_todas()


def listar_alertas(estado=None, severidad=None, limite=100):
    return registro.listar_alertas(estado=estado, severidad=severidad,
                                   limite=limite)
