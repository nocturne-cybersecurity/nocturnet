"""Respuestas automáticas y manuales ante amenazas detectadas."""

from system import protection
from system.logs import registro
from system.util import es_ip_local

DURACION_CRITICA = 900   # 15 minutos
DURACION_ALTA = 600      # 10 minutos
DURACION_MEDIA = 300     # 5 minutos


def responder_a_alerta(alerta):
    """Bloquea automáticamente la IP origen si la protección está activa."""
    if not protection.esta_protegido() or not protection.auto_respuesta_activa():
        return None
    ip = alerta.get("ip")
    if not ip or es_ip_local(ip):
        return None
    if protection.esta_bloqueado(ip):
        return None
    if alerta.get("severidad") == "critica":
        duracion = DURACION_CRITICA
    elif alerta.get("severidad") == "alta":
        duracion = DURACION_ALTA
    else:
        duracion = DURACION_MEDIA
    bloqueo = protection.bloquear_ip(
        ip,
        motivo=f"Respuesta automática: {alerta.get('titulo', 'amenaza detectada')}",
        duracion=duracion,
        origen="auto",
    )
    if not bloqueo:
        return None
    minutos = duracion // 60
    registro.agregar_evento(
        "respuesta",
        "media",
        "IP bloqueada automáticamente",
        f"Se bloqueó {ip} durante {minutos} min tras detectar «{alerta.get('titulo')}».",
        ip=ip,
        puerto=alerta.get("puerto"),
        detalles={
            "alerta_id": alerta.get("id"),
            "motivo": alerta.get("titulo"),
            "duracion": duracion,
            "modo": "automático",
        },
    )
    return bloqueo


def bloquear_manual(ip, motivo="Bloqueo manual", duracion=1800):
    ip = str(ip or "").strip()
    if es_ip_local(ip):
        raise ValueError("No se puede bloquear una IP local o privada")
    bloqueo = protection.bloquear_ip(ip, motivo=motivo, duracion=duracion,
                                     origen="manual")
    if not bloqueo:
        raise ValueError("No se pudo bloquear la IP")
    registro.agregar_evento(
        "respuesta",
        "media",
        "IP bloqueada manualmente",
        f"El analista bloqueó {ip}: {motivo}.",
        ip=ip,
        detalles={"motivo": motivo, "duracion": duracion, "modo": "manual"},
    )
    return bloqueo


def desbloquear_manual(ip):
    ip = str(ip or "").strip()
    if not protection.desbloquear_ip(ip):
        return False
    registro.agregar_evento(
        "respuesta",
        "info",
        "IP desbloqueada",
        f"Se retiró el bloqueo de {ip}.",
        ip=ip,
        detalles={"modo": "manual"},
    )
    return True
