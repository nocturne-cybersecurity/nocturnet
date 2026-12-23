"""Registro central de eventos y alertas con persistencia en SQLite."""

import threading
import time
from collections import deque

from system import db
from system.util import hora_texto, nombre_servicio

MAX_EVENTOS = 20000
MAX_ALERTAS = 3000

SEVERIDADES = ("info", "baja", "media", "alta", "critica")
ORDEN_SEVERIDAD = {s: i for i, s in enumerate(SEVERIDADES)}

CATEGORIAS_SERIE = {
    "escaneo": "escaneos",
    "nmap": "escaneos",
    "bot": "bots",
    "hack": "hackeos",
}

_CAMPOS_ALERTA_ACTUALIZABLES = {
    "tipo", "severidad", "titulo", "descripcion", "ip", "puerto", "servicio",
    "estado", "repeticiones", "detalles", "resuelta_ts", "ultima_ts",
}

_CAMPOS_EVENTO_ACTUALIZABLES = {
    "tipo", "severidad", "titulo", "mensaje", "puerto", "servicio", "detalles",
}


def _evento_desde_fila(fila):
    return {
        "id": fila["id"],
        "ts": fila["ts"],
        "hora": fila["hora"],
        "tipo": fila["tipo"],
        "severidad": fila["severidad"],
        "titulo": fila["titulo"],
        "mensaje": fila["mensaje"] or "",
        "ip": fila["ip"],
        "puerto": fila["puerto"],
        "servicio": fila["servicio"],
        "detalles": db.texto_a_json(fila["detalles"]),
    }


def _alerta_desde_fila(fila):
    alerta = {
        "id": fila["id"],
        "ts": fila["ts"],
        "hora": fila["hora"],
        "tipo": fila["tipo"],
        "severidad": fila["severidad"],
        "titulo": fila["titulo"],
        "descripcion": fila["descripcion"] or "",
        "ip": fila["ip"],
        "puerto": fila["puerto"],
        "servicio": fila["servicio"],
        "estado": fila["estado"],
        "repeticiones": fila["repeticiones"] or 1,
        "detalles": db.texto_a_json(fila["detalles"]),
    }
    if fila["resuelta_ts"] is not None:
        alerta["resuelta_ts"] = fila["resuelta_ts"]
    if fila["ultima_ts"] is not None:
        alerta["ultima_ts"] = fila["ultima_ts"]
    return alerta


class Registro:
    def __init__(self):
        self._lock = threading.RLock()
        self._eventos = deque(maxlen=MAX_EVENTOS)
        self._alertas = deque(maxlen=MAX_ALERTAS)
        self._sig_evento = 0
        self._sig_alerta = 0
        self._inicio = time.time()
        self._total_eventos = 0
        self._total_alertas = 0
        self._alertas_activas = 0
        self._conteo_tipos = {}
        self._conteo_sev = {}
        self._puertos = {}
        self._ips = {}
        self._hack_ips = {}
        self._bot_ips = {}
        self._scan_ips = {}
        self._hack_patrones = {}
        self._hack_criticos = 0
        self._bot_tipos = {}
        self._bot_ua = {}
        self._bots_agresivos = 0
        self._escaneos_detectados = 0
        self._nmap_detectados = 0
        try:
            self._hidratar()
        except Exception:
            # Si la base de datos falla, el panel sigue funcionando en memoria
            pass

    # ------------------------------------------------------------------ carga
    def _hidratar(self):
        """Recupera el histórico reciente y los contadores desde SQLite."""
        with self._lock:
            filas = db.consultar(
                "SELECT * FROM eventos ORDER BY id DESC LIMIT ?", (MAX_EVENTOS,))
            for fila in reversed(filas):
                self._eventos.append(_evento_desde_fila(fila))

            filas = db.consultar(
                "SELECT * FROM alertas ORDER BY id DESC LIMIT ?", (MAX_ALERTAS,))
            for fila in reversed(filas):
                self._alertas.append(_alerta_desde_fila(fila))

            self._sig_evento = db.consultar_uno(
                "SELECT COALESCE(MAX(id), 0) AS m FROM eventos")["m"]
            self._sig_alerta = db.consultar_uno(
                "SELECT COALESCE(MAX(id), 0) AS m FROM alertas")["m"]
            self._total_eventos = db.consultar_uno(
                "SELECT COUNT(*) AS n FROM eventos")["n"]
            self._total_alertas = db.consultar_uno(
                "SELECT COUNT(*) AS n FROM alertas")["n"]
            self._alertas_activas = db.consultar_uno(
                "SELECT COUNT(*) AS n FROM alertas WHERE estado = 'activa'")["n"]

            self._conteo_tipos = {
                f["tipo"]: f["n"] for f in db.consultar(
                    "SELECT tipo, COUNT(*) AS n FROM eventos GROUP BY tipo")
            }
            self._conteo_sev = {
                f["severidad"]: f["n"] for f in db.consultar(
                    "SELECT severidad, COUNT(*) AS n FROM eventos GROUP BY severidad")
            }
            self._ips = {
                f["ip"]: f["n"] for f in db.consultar(
                    "SELECT ip, COUNT(*) AS n FROM eventos "
                    "WHERE ip IS NOT NULL GROUP BY ip")
            }
            self._puertos = {
                int(f["puerto"]): f["n"] for f in db.consultar(
                    "SELECT puerto, COUNT(*) AS n FROM eventos "
                    "WHERE puerto IS NOT NULL GROUP BY puerto")
            }
            self._hack_ips = {
                f["ip"]: f["n"] for f in db.consultar(
                    "SELECT ip, COUNT(*) AS n FROM eventos "
                    "WHERE ip IS NOT NULL AND tipo = 'hack' GROUP BY ip")
            }
            self._bot_ips = {
                f["ip"]: f["n"] for f in db.consultar(
                    "SELECT ip, COUNT(*) AS n FROM eventos "
                    "WHERE ip IS NOT NULL AND tipo = 'bot' GROUP BY ip")
            }
            self._scan_ips = {
                f["ip"]: f["n"] for f in db.consultar(
                    "SELECT ip, COUNT(*) AS n FROM eventos "
                    "WHERE ip IS NOT NULL AND tipo IN ('escaneo', 'nmap') GROUP BY ip")
            }
            self._hack_patrones = {}
            self._hack_criticos = 0
            for fila in db.consultar(
                    "SELECT severidad, titulo, detalles FROM eventos WHERE tipo = 'hack'"):
                if fila["severidad"] == "critica":
                    self._hack_criticos += 1
                d = db.texto_a_json(fila["detalles"])
                patron = d.get("patron") or fila["titulo"] or "Otro"
                self._hack_patrones[patron] = self._hack_patrones.get(patron, 0) + 1
            self._bot_tipos = {}
            self._bot_ua = {}
            self._bots_agresivos = 0
            for fila in db.consultar(
                    "SELECT titulo, detalles FROM eventos WHERE tipo = 'bot'"):
                d = db.texto_a_json(fila["detalles"])
                bot = d.get("bot") or fila["titulo"] or "Bot"
                ua = d.get("user_agent") or bot
                self._bot_tipos[bot] = self._bot_tipos.get(bot, 0) + 1
                self._bot_ua[ua] = self._bot_ua.get(ua, 0) + 1
                if d.get("agresivo"):
                    self._bots_agresivos += 1
            self._escaneos_detectados = db.consultar_uno(
                "SELECT COUNT(*) AS n FROM eventos WHERE tipo IN ('escaneo', 'nmap') "
                "AND job_id IS NULL")["n"]
            self._nmap_detectados = db.consultar_uno(
                "SELECT COUNT(*) AS n FROM eventos WHERE tipo = 'nmap' "
                "AND job_id IS NULL")["n"]

    # ------------------------------------------------------------------ eventos
    def agregar_evento(self, tipo, severidad="info", titulo="", mensaje="",
                       ip=None, puerto=None, servicio=None, detalles=None):
        ahora = time.time()
        if severidad not in ORDEN_SEVERIDAD:
            severidad = "info"
        if puerto is not None:
            try:
                puerto = int(puerto)
            except (TypeError, ValueError):
                puerto = None
        if servicio is None and puerto is not None:
            servicio = nombre_servicio(puerto)
        detalles = detalles or {}
        try:
            job_id = int(detalles.get("job_id")) if detalles.get("job_id") else None
        except (TypeError, ValueError):
            job_id = None

        with self._lock:
            try:
                nuevo_id = db.insertar(
                    "INSERT INTO eventos (ts, hora, tipo, severidad, titulo, mensaje, "
                    "ip, puerto, servicio, detalles, job_id) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (ahora, hora_texto(ahora), tipo, severidad, titulo or tipo,
                     mensaje, ip, puerto, servicio,
                     db.json_a_texto(detalles), job_id),
                )
            except Exception:
                nuevo_id = self._sig_evento + 1
            self._sig_evento = max(self._sig_evento, nuevo_id)
            evento = {
                "id": nuevo_id,
                "ts": ahora,
                "hora": hora_texto(ahora),
                "tipo": tipo,
                "severidad": severidad,
                "titulo": titulo or tipo,
                "mensaje": mensaje,
                "ip": ip,
                "puerto": puerto,
                "servicio": servicio,
                "detalles": detalles,
            }
            self._eventos.append(evento)
            self._total_eventos += 1
            self._conteo_tipos[tipo] = self._conteo_tipos.get(tipo, 0) + 1
            self._conteo_sev[severidad] = self._conteo_sev.get(severidad, 0) + 1
            if tipo in ("escaneo", "nmap") and job_id is None:
                self._escaneos_detectados += 1
                if tipo == "nmap":
                    self._nmap_detectados += 1
            if ip:
                self._ips[ip] = self._ips.get(ip, 0) + 1
                if tipo == "hack":
                    self._hack_ips[ip] = self._hack_ips.get(ip, 0) + 1
                elif tipo == "bot":
                    self._bot_ips[ip] = self._bot_ips.get(ip, 0) + 1
                elif tipo in ("escaneo", "nmap"):
                    self._scan_ips[ip] = self._scan_ips.get(ip, 0) + 1
            if tipo == "hack":
                if severidad == "critica":
                    self._hack_criticos += 1
                patron = detalles.get("patron") or titulo or "Otro"
                self._hack_patrones[patron] = self._hack_patrones.get(patron, 0) + 1
            elif tipo == "bot":
                bot = detalles.get("bot") or titulo or "Bot"
                ua = detalles.get("user_agent") or bot
                self._bot_tipos[bot] = self._bot_tipos.get(bot, 0) + 1
                self._bot_ua[ua] = self._bot_ua.get(ua, 0) + 1
                if detalles.get("agresivo"):
                    self._bots_agresivos += 1
            if puerto is not None:
                self._puertos[puerto] = self._puertos.get(puerto, 0) + 1
            return dict(evento)

    def actualizar_evento(self, evento_id, **campos):
        """Actualiza un evento existente y mantiene los contadores coherentes.

        Se usa para reflejar el avance de un escaneo (más puertos, ascenso de
        escaneo a Nmap) en el mismo registro sin duplicar eventos.
        """
        campos = {k: v for k, v in campos.items()
                  if k in _CAMPOS_EVENTO_ACTUALIZABLES}
        if not campos:
            return None
        if "severidad" in campos and campos["severidad"] not in ORDEN_SEVERIDAD:
            campos.pop("severidad", None)
        if "detalles" in campos and not isinstance(campos["detalles"], dict):
            campos["detalles"] = {}
        if not campos:
            return None
        with self._lock:
            for evento in reversed(self._eventos):
                if evento["id"] != evento_id:
                    continue
                viejo_tipo = evento.get("tipo")
                viejo_sev = evento.get("severidad")
                ip = evento.get("ip")
                nuevo_tipo = campos.get("tipo", viejo_tipo)
                nuevo_sev = campos.get("severidad", viejo_sev)
                evento.update(campos)
                if nuevo_tipo != viejo_tipo:
                    restante = self._conteo_tipos.get(viejo_tipo, 1) - 1
                    if restante <= 0:
                        self._conteo_tipos.pop(viejo_tipo, None)
                    else:
                        self._conteo_tipos[viejo_tipo] = restante
                    self._conteo_tipos[nuevo_tipo] = (
                        self._conteo_tipos.get(nuevo_tipo, 0) + 1)
                    era_scan = viejo_tipo in ("escaneo", "nmap")
                    es_scan = nuevo_tipo in ("escaneo", "nmap")
                    if era_scan and not es_scan:
                        self._escaneos_detectados = max(
                            0, self._escaneos_detectados - 1)
                        if ip and ip in self._scan_ips:
                            self._scan_ips[ip] = max(0, self._scan_ips[ip] - 1)
                    elif es_scan and not era_scan:
                        self._escaneos_detectados += 1
                        if ip:
                            self._scan_ips[ip] = self._scan_ips.get(ip, 0) + 1
                    if viejo_tipo == "nmap" and nuevo_tipo != "nmap":
                        self._nmap_detectados = max(0, self._nmap_detectados - 1)
                    elif nuevo_tipo == "nmap" and viejo_tipo != "nmap":
                        self._nmap_detectados += 1
                if nuevo_sev != viejo_sev:
                    restante = self._conteo_sev.get(viejo_sev, 1) - 1
                    if restante <= 0:
                        self._conteo_sev.pop(viejo_sev, None)
                    else:
                        self._conteo_sev[viejo_sev] = restante
                    self._conteo_sev[nuevo_sev] = (
                        self._conteo_sev.get(nuevo_sev, 0) + 1)
                sets = []
                valores = []
                for clave, valor in campos.items():
                    sets.append(f"{clave} = ?")
                    if clave == "detalles":
                        valor = db.json_a_texto(valor)
                    valores.append(valor)
                valores.append(evento_id)
                try:
                    db.ejecutar(
                        f"UPDATE eventos SET {', '.join(sets)} WHERE id = ?",
                        tuple(valores),
                    )
                except Exception:
                    pass
                return dict(evento)
            # Evento fuera de la caché en memoria (histórico muy grande).
            try:
                fila = db.consultar_uno(
                    "SELECT * FROM eventos WHERE id = ?", (evento_id,))
                if not fila:
                    return None
                sets = []
                valores = []
                for clave, valor in campos.items():
                    sets.append(f"{clave} = ?")
                    if clave == "detalles":
                        valor = db.json_a_texto(valor)
                    valores.append(valor)
                valores.append(evento_id)
                db.ejecutar(
                    f"UPDATE eventos SET {', '.join(sets)} WHERE id = ?",
                    tuple(valores))
                fila = db.consultar_uno(
                    "SELECT * FROM eventos WHERE id = ?", (evento_id,))
                return _evento_desde_fila(fila) if fila else None
            except Exception:
                return None

    def promover_escaneo(self, ip, desde_ts, tipo, severidad, titulo, mensaje,
                         puerto=None, servicio=None, detalles=None):
        """Convierte el último evento de escaneo de una IP en su versión escalada.

        Evita mostrar dos detecciones (escaneo + Nmap) para un mismo barrido.
        """
        detalles = detalles or {}
        with self._lock:
            for evento in reversed(self._eventos):
                if (evento.get("ip") == ip and evento.get("tipo") in ("escaneo", "nmap")
                        and evento.get("ts", 0) >= desde_ts):
                    viejo_tipo = evento["tipo"]
                    viejo_sev = evento["severidad"]
                    evento.update({
                        "tipo": tipo,
                        "severidad": severidad,
                        "titulo": titulo,
                        "mensaje": mensaje,
                        "puerto": puerto,
                        "servicio": servicio,
                        "detalles": detalles,
                    })
                    if viejo_tipo != tipo:
                        restante = self._conteo_tipos.get(viejo_tipo, 1) - 1
                        if restante <= 0:
                            self._conteo_tipos.pop(viejo_tipo, None)
                        else:
                            self._conteo_tipos[viejo_tipo] = restante
                        self._conteo_tipos[tipo] = self._conteo_tipos.get(tipo, 0) + 1
                        if viejo_tipo == "escaneo" and tipo == "nmap":
                            self._nmap_detectados += 1
                    if viejo_sev != severidad:
                        restante = self._conteo_sev.get(viejo_sev, 1) - 1
                        if restante <= 0:
                            self._conteo_sev.pop(viejo_sev, None)
                        else:
                            self._conteo_sev[viejo_sev] = restante
                        self._conteo_sev[severidad] = self._conteo_sev.get(severidad, 0) + 1
                    try:
                        db.ejecutar(
                            "UPDATE eventos SET tipo = ?, severidad = ?, titulo = ?, "
                            "mensaje = ?, puerto = ?, servicio = ?, detalles = ? "
                            "WHERE id = ?",
                            (tipo, severidad, titulo, mensaje, puerto, servicio,
                             db.json_a_texto(detalles), evento["id"]),
                        )
                    except Exception:
                        pass
                    return dict(evento)
        return None

    # ------------------------------------------------------------------ alertas
    def crear_alerta(self, tipo, severidad, titulo, descripcion="", ip=None,
                     puerto=None, detalles=None):
        ahora = time.time()
        if severidad not in ORDEN_SEVERIDAD:
            severidad = "media"
        if puerto is not None:
            try:
                puerto = int(puerto)
            except (TypeError, ValueError):
                puerto = None
        detalles = detalles or {}
        servicio = nombre_servicio(puerto) if puerto is not None else None
        with self._lock:
            try:
                nuevo_id = db.insertar(
                    "INSERT INTO alertas (ts, hora, tipo, severidad, titulo, "
                    "descripcion, ip, puerto, servicio, estado, repeticiones, "
                    "detalles, resuelta_ts, ultima_ts) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'activa', 1, ?, NULL, NULL)",
                    (ahora, hora_texto(ahora), tipo, severidad, titulo, descripcion,
                     ip, puerto, servicio, db.json_a_texto(detalles)),
                )
            except Exception:
                nuevo_id = self._sig_alerta + 1
            self._sig_alerta = max(self._sig_alerta, nuevo_id)
            alerta = {
                "id": nuevo_id,
                "ts": ahora,
                "hora": hora_texto(ahora),
                "tipo": tipo,
                "severidad": severidad,
                "titulo": titulo,
                "descripcion": descripcion,
                "ip": ip,
                "puerto": puerto,
                "servicio": servicio,
                "estado": "activa",
                "repeticiones": 1,
                "detalles": detalles,
            }
            self._alertas.append(alerta)
            self._total_alertas += 1
            self._alertas_activas += 1
            return alerta

    def actualizar_alerta(self, alerta_id, **campos):
        campos = {k: v for k, v in campos.items() if k in _CAMPOS_ALERTA_ACTUALIZABLES}
        if not campos:
            return None
        with self._lock:
            for alerta in reversed(self._alertas):
                if alerta["id"] == alerta_id:
                    alerta.update(campos)
                    sets = []
                    valores = []
                    for clave, valor in campos.items():
                        sets.append(f"{clave} = ?")
                        valores.append(db.json_a_texto(valor) if clave == "detalles" else valor)
                    valores.append(alerta_id)
                    try:
                        db.ejecutar(
                            f"UPDATE alertas SET {', '.join(sets)} WHERE id = ?",
                            tuple(valores),
                        )
                    except Exception:
                        pass
                    return dict(alerta)
        return None

    def resolver_alerta(self, alerta_id):
        with self._lock:
            ahora = time.time()
            for alerta in self._alertas:
                if alerta["id"] == alerta_id and alerta["estado"] == "activa":
                    alerta["estado"] = "resuelta"
                    alerta["resuelta_ts"] = ahora
                    self._alertas_activas = max(0, self._alertas_activas - 1)
                    try:
                        db.ejecutar(
                            "UPDATE alertas SET estado = 'resuelta', resuelta_ts = ? "
                            "WHERE id = ? AND estado = 'activa'",
                            (ahora, alerta_id),
                        )
                    except Exception:
                        pass
                    return dict(alerta)
            # Alerta antigua fuera de la caché en memoria: actualizar en SQLite.
            try:
                fila = db.consultar_uno(
                    "SELECT * FROM alertas WHERE id = ? AND estado = 'activa'",
                    (alerta_id,),
                )
                if not fila:
                    return None
                db.ejecutar(
                    "UPDATE alertas SET estado = 'resuelta', resuelta_ts = ? "
                    "WHERE id = ? AND estado = 'activa'",
                    (ahora, alerta_id),
                )
                fila["estado"] = "resuelta"
                fila["resuelta_ts"] = ahora
                self._alertas_activas = max(0, self._alertas_activas - 1)
                return _alerta_desde_fila(fila)
            except Exception:
                return None

    def resolver_todas(self):
        with self._lock:
            ahora = time.time()
            n = 0
            for alerta in self._alertas:
                if alerta["estado"] == "activa":
                    alerta["estado"] = "resuelta"
                    alerta["resuelta_ts"] = ahora
                    n += 1
            self._alertas_activas = 0
            try:
                db.ejecutar(
                    "UPDATE alertas SET estado = 'resuelta', resuelta_ts = ? "
                    "WHERE estado = 'activa'",
                    (ahora,),
                )
            except Exception:
                pass
            return n

    def buscar_alerta_activa(self, tipo, titulo, ip, puerto, desde_ts):
        """Busca una alerta activa equivalente para deduplicar sin límite de memoria."""
        with self._lock:
            fila = db.consultar_uno(
                "SELECT * FROM alertas WHERE estado = 'activa' AND tipo = ? "
                "AND titulo = ? AND ip IS ? AND puerto IS ? AND ts >= ? "
                "ORDER BY id DESC LIMIT 1",
                (tipo, titulo, ip, puerto, desde_ts),
            )
        return _alerta_desde_fila(fila) if fila else None

    def buscar_alerta_escaneo(self, ip, desde_ts):
        """Busca una alerta activa de escaneo reciente de una IP (para escalar a Nmap)."""
        with self._lock:
            fila = db.consultar_uno(
                "SELECT * FROM alertas WHERE estado = 'activa' AND ip = ? "
                "AND tipo IN ('escaneo', 'nmap') AND ts >= ? "
                "ORDER BY id DESC LIMIT 1",
                (ip, desde_ts),
            )
        return _alerta_desde_fila(fila) if fila else None

    def listar_alertas(self, estado=None, severidad=None, limite=100):
        with self._lock:
            salida = []
            for alerta in reversed(self._alertas):
                if estado and alerta["estado"] != estado:
                    continue
                if severidad and alerta["severidad"] != severidad:
                    continue
                salida.append(dict(alerta))
                if len(salida) >= limite:
                    break
            return salida

    # ------------------------------------------------------------------ consultas
    def listar_eventos(self, tipo=None, severidad=None, ip=None, limite=100,
                       desde_id=None):
        with self._lock:
            tipos = None
            if tipo:
                tipos = {tipo} if isinstance(tipo, str) else set(tipo)
            salida = []
            for evento in reversed(self._eventos):
                if tipos and evento["tipo"] not in tipos:
                    continue
                if severidad and evento["severidad"] != severidad:
                    continue
                if ip and evento["ip"] != ip:
                    continue
                if desde_id is not None and evento["id"] <= desde_id:
                    continue
                salida.append(dict(evento))
                if len(salida) >= limite:
                    break
            return salida

    def buscar_eventos(self, tipo=None, severidad=None, ip=None, q=None,
                       limite=100, offset=0, solo_detectados=False):
        """Consulta el histórico completo en SQLite con filtros y paginación."""
        where = []
        params = []
        if solo_detectados:
            where.append("job_id IS NULL")
        if tipo:
            tipos = [tipo] if isinstance(tipo, str) else list(tipo)
            where.append("tipo IN (%s)" % ",".join("?" for _ in tipos))
            params.extend(tipos)
        if severidad:
            where.append("severidad = ?")
            params.append(severidad)
        if ip:
            where.append("ip = ?")
            params.append(ip)
        if q:
            like = f"%{q}%"
            where.append("(titulo LIKE ? OR mensaje LIKE ? OR ip LIKE ?)")
            params.extend([like, like, like])
        clausula = (" WHERE " + " AND ".join(where)) if where else ""
        with self._lock:
            total = db.consultar_uno(
                f"SELECT COUNT(*) AS n FROM eventos{clausula}", tuple(params))["n"]
            filas = db.consultar(
                f"SELECT * FROM eventos{clausula} ORDER BY id DESC LIMIT ? OFFSET ?",
                tuple(params) + (limite, offset))
        return [_evento_desde_fila(f) for f in filas], total

    def buscar_alertas(self, estado=None, severidad=None, q=None,
                       limite=100, offset=0):
        where = []
        params = []
        if estado:
            where.append("estado = ?")
            params.append(estado)
        if severidad:
            where.append("severidad = ?")
            params.append(severidad)
        if q:
            like = f"%{q}%"
            where.append("(titulo LIKE ? OR descripcion LIKE ? OR ip LIKE ?)")
            params.extend([like, like, like])
        clausula = (" WHERE " + " AND ".join(where)) if where else ""
        with self._lock:
            total = db.consultar_uno(
                f"SELECT COUNT(*) AS n FROM alertas{clausula}", tuple(params))["n"]
            filas = db.consultar(
                f"SELECT * FROM alertas{clausula} ORDER BY id DESC LIMIT ? OFFSET ?",
                tuple(params) + (limite, offset))
        return [_alerta_desde_fila(f) for f in filas], total

    def resumen_alertas(self):
        with self._lock:
            try:
                activas = db.consultar_uno(
                    "SELECT COUNT(*) AS n FROM alertas WHERE estado = 'activa'")["n"]
                criticas = db.consultar_uno(
                    "SELECT COUNT(*) AS n FROM alertas WHERE estado = 'activa' "
                    "AND severidad = 'critica'")["n"]
                altas = db.consultar_uno(
                    "SELECT COUNT(*) AS n FROM alertas WHERE estado = 'activa' "
                    "AND severidad = 'alta'")["n"]
                resueltas = db.consultar_uno(
                    "SELECT COUNT(*) AS n FROM alertas WHERE estado = 'resuelta'")["n"]
                return {"activas": activas, "criticas": criticas,
                        "altas": altas, "resueltas": resueltas}
            except Exception:
                activas = [a for a in self._alertas if a["estado"] == "activa"]
                return {
                    "activas": len(activas),
                    "criticas": sum(1 for a in activas if a["severidad"] == "critica"),
                    "altas": sum(1 for a in activas if a["severidad"] == "alta"),
                    "resueltas": sum(1 for a in self._alertas
                                     if a["estado"] == "resuelta"),
                }

    def _top(self, conteo, limite, con_puerto=False):
        pares = sorted(conteo.items(), key=lambda x: (-x[1], x[0]))[:limite]
        if con_puerto:
            return [{"puerto": p, "servicio": nombre_servicio(p), "total": c}
                    for p, c in pares]
        return [{"ip": ip, "total": c} for ip, c in pares]

    def estadisticas(self):
        with self._lock:
            return {
                "inicio": self._inicio,
                "uptime": time.time() - self._inicio,
                "total_eventos": self._total_eventos,
                "eventos_en_memoria": len(self._eventos),
                "alertas_activas": self._alertas_activas,
                "alertas_totales": self._total_alertas,
                "conteo_tipos": dict(self._conteo_tipos),
                "conteo_severidad": dict(self._conteo_sev),
                "escaneos_detectados": self._escaneos_detectados,
                "nmap_detectados": self._nmap_detectados,
                "ips_unicas": len(self._ips),
                "puertos_unicos": len(self._puertos),
                "top_ips": self._top(self._ips, 6),
                "top_ips_hack": self._top(self._hack_ips, 5),
                "top_ips_bot": self._top(self._bot_ips, 5),
                "top_ips_scan": self._top(self._scan_ips, 5),
                "top_puertos": self._top(self._puertos, 8, con_puerto=True),
                "bots_agresivos": self._bots_agresivos,
                "bot_ips_unicas": len(self._bot_ips),
                "bot_tipos_unicos": len(self._bot_tipos),
                "top_bots": [
                    {"bot": k, "total": v} for k, v in
                    sorted(self._bot_tipos.items(), key=lambda x: (-x[1], x[0]))[:10]
                ],
                "top_ua_bots": [
                    {"ua": k, "total": v} for k, v in
                    sorted(self._bot_ua.items(), key=lambda x: (-x[1], x[0]))[:10]
                ],
                "hack_criticos": self._hack_criticos,
                "hack_ips_unicas": len(self._hack_ips),
                "hack_patrones_unicos": len(self._hack_patrones),
                "hack_patrones": [
                    {"patron": k, "total": v} for k, v in
                    sorted(self._hack_patrones.items(),
                           key=lambda x: (-x[1], x[0]))[:12]
                ],
            }

    def serie_temporal(self, buckets=24, intervalo=5.0):
        """Actividad agrupada en `buckets` intervalos de `intervalo` segundos."""
        ahora = time.time()
        inicio = ahora - buckets * intervalo
        serie = []
        for i in range(buckets):
            t0 = inicio + i * intervalo
            serie.append({
                "t": hora_texto(t0 + intervalo / 2),
                "escaneos": 0,
                "bots": 0,
                "hackeos": 0,
                "alertas": 0,
                "conexiones": 0,
                "total": 0,
            })
        with self._lock:
            for evento in self._eventos:
                ts = evento["ts"]
                if ts < inicio:
                    continue
                idx = int((ts - inicio) // intervalo)
                if idx < 0 or idx >= buckets:
                    continue
                cubo = serie[idx]
                cat = CATEGORIAS_SERIE.get(evento["tipo"])
                if cat:
                    cubo[cat] += 1
                    cubo["total"] += 1
                elif evento["tipo"] in ("conexion", "proteccion"):
                    cubo["conexiones"] += 1
            for alerta in self._alertas:
                ts = alerta["ts"]
                if ts < inicio:
                    continue
                idx = int((ts - inicio) // intervalo)
                if 0 <= idx < buckets:
                    serie[idx]["alertas"] += 1
                    serie[idx]["total"] += 1
        return serie

    def conteo_severidad_alertas(self):
        with self._lock:
            conteo = {s: 0 for s in SEVERIDADES}
            for alerta in self._alertas:
                conteo[alerta["severidad"]] = conteo.get(alerta["severidad"], 0) + 1
            return conteo

    # ------------------------------------------------------------------ limpieza
    def limpiar(self, que="todo"):
        with self._lock:
            if que in ("todo", "eventos"):
                try:
                    db.ejecutar("DELETE FROM eventos")
                except Exception:
                    pass
                self._eventos.clear()
                self._total_eventos = 0
                self._conteo_tipos.clear()
                self._conteo_sev.clear()
                self._puertos.clear()
                self._ips.clear()
                self._hack_ips.clear()
                self._bot_ips.clear()
                self._scan_ips.clear()
                self._hack_patrones.clear()
                self._hack_criticos = 0
                self._bot_tipos.clear()
                self._bot_ua.clear()
                self._bots_agresivos = 0
                self._escaneos_detectados = 0
                self._nmap_detectados = 0
                self._inicio = time.time()
            if que in ("todo", "alertas"):
                try:
                    db.ejecutar("DELETE FROM alertas")
                except Exception:
                    pass
                self._alertas.clear()
                self._total_alertas = 0
                self._alertas_activas = 0


registro = Registro()
