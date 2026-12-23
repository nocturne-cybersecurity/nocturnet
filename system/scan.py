"""Escaneos reales con Nmap sobre localhost, con historial persistente."""

import copy
import json
import re
import shutil
import subprocess
import threading
import time
import xml.etree.ElementTree as ET

from services.servicios import SERVICIOS_SIMULADOS
from system import db
from system.logs import registro
from system.util import limpiar_texto, nombre_servicio

OBJETIVOS_PERMITIDOS = {"127.0.0.1", "localhost", "::1"}
MAX_PUERTOS = 2000
MAX_JOBS = 25

_lock = threading.RLock()
_jobs = []          # más recientes primero
_sig_job = 0
_ultimo_fin_local = 0.0


def _parsear_puertos(puertos):
    texto = str(puertos or "1-2000").strip()
    if not re.fullmatch(r"[0-9,\-\s]{1,120}", texto):
        raise ValueError("Rango de puertos inválido (ej: 1-1024 o 22,80,443)")
    resultado = []
    vistos = set()
    for parte in texto.replace(" ", "").split(","):
        if not parte:
            continue
        if "-" in parte:
            try:
                ini, fin = (int(x) for x in parte.split("-", 1))
            except ValueError:
                raise ValueError("Rango de puertos inválido")
            if ini < 1 or fin > 65535 or ini > fin:
                raise ValueError("Rango de puertos fuera de 1-65535")
            for p in range(ini, fin + 1):
                if p not in vistos:
                    vistos.add(p)
                    resultado.append(p)
                    if len(resultado) > MAX_PUERTOS:
                        raise ValueError(f"Máximo {MAX_PUERTOS} puertos por escaneo")
        else:
            try:
                p = int(parte)
            except ValueError:
                raise ValueError("Puerto inválido")
            if p < 1 or p > 65535:
                raise ValueError("Puerto fuera de 1-65535")
            if p not in vistos:
                vistos.add(p)
                resultado.append(p)
    if not resultado:
        raise ValueError("Debes indicar al menos un puerto")
    return resultado


def _validar(objetivo, puertos):
    objetivo = (objetivo or "127.0.0.1").strip()
    if objetivo not in OBJETIVOS_PERMITIDOS:
        raise ValueError("Solo se permite escanear localhost (127.0.0.1)")
    lista = _parsear_puertos(puertos)
    # Compactar a rangos para pasarlo a nmap
    partes = []
    ini = prev = lista[0]
    for p in lista[1:]:
        if p == prev + 1:
            prev = p
            continue
        partes.append(str(ini) if ini == prev else f"{ini}-{prev}")
        ini = prev = p
    partes.append(str(ini) if ini == prev else f"{ini}-{prev}")
    return objetivo, ",".join(partes), lista


def _fila_a_job(fila):
    try:
        abiertos = json.loads(fila["abiertos"] or "[]")
        if not isinstance(abiertos, list):
            abiertos = []
    except (TypeError, ValueError):
        abiertos = []
    return {
        "id": fila["id"],
        "tipo": fila["tipo"],
        "objetivo": fila["objetivo"],
        "puertos": fila["puertos"],
        "estado": fila["estado"],
        "inicio": fila["inicio"],
        "hora": fila["hora"],
        "fin": fila["fin"],
        "duracion": fila["duracion"],
        "abiertos": abiertos,
        "total_abiertos": fila["total_abiertos"] or 0,
        "error": fila["error"],
        "mensaje": fila["mensaje"] or "",
    }


def _hidratar():
    global _sig_job
    with _lock:
        filas = db.consultar(
            "SELECT * FROM escaneos ORDER BY id DESC LIMIT ?", (MAX_JOBS,))
        for fila in filas:
            job = _fila_a_job(fila)
            if job["estado"] == "en_curso":
                ahora = time.time()
                job.update({
                    "estado": "error",
                    "fin": ahora,
                    "duracion": round(max(0.0, ahora - job["inicio"]), 2),
                    "error": "Interrumpido al cerrar Nocturnet",
                    "mensaje": "El escaneo se interrumpió antes de terminar",
                })
                try:
                    db.ejecutar(
                        "UPDATE escaneos SET estado = 'error', fin = ?, duracion = ?, "
                        "error = ?, mensaje = ? WHERE id = ?",
                        (job["fin"], job["duracion"], job["error"], job["mensaje"],
                         job["id"]),
                    )
                except Exception:
                    pass
            _jobs.append(job)
        _sig_job = db.consultar_uno(
            "SELECT COALESCE(MAX(id), 0) AS m FROM escaneos")["m"]


try:
    _hidratar()
except Exception:
    pass


def _nuevo_job(tipo, objetivo, puertos):
    global _sig_job
    ahora = time.time()
    with _lock:
        job = {
            "id": 0,
            "tipo": tipo,
            "objetivo": objetivo,
            "puertos": puertos,
            "estado": "en_curso",
            "inicio": ahora,
            "hora": time.strftime("%H:%M:%S", time.localtime(ahora)),
            "fin": None,
            "duracion": None,
            "abiertos": [],
            "total_abiertos": 0,
            "error": None,
            "mensaje": "Escaneo en curso…",
        }
        try:
            job["id"] = db.insertar(
                "INSERT INTO escaneos (tipo, objetivo, puertos, estado, inicio, hora, "
                "fin, duracion, abiertos, total_abiertos, error, mensaje) "
                "VALUES (?, ?, ?, 'en_curso', ?, ?, NULL, NULL, '[]', 0, NULL, ?)",
                (tipo, objetivo, puertos, ahora, job["hora"], job["mensaje"]),
            )
        except Exception:
            _sig_job += 1
            job["id"] = _sig_job
        _sig_job = max(_sig_job, job["id"])
        _jobs.insert(0, job)
        del _jobs[MAX_JOBS:]
        return copy.deepcopy(job)


def _actualizar_job(job_id, **campos):
    global _ultimo_fin_local
    with _lock:
        for job in _jobs:
            if job["id"] == job_id:
                job.update(campos)
                if (campos.get("estado") not in (None, "en_curso")
                        and job["tipo"] == "nmap"
                        and job["objetivo"] in OBJETIVOS_PERMITIDOS):
                    _ultimo_fin_local = time.time()
                copia = copy.deepcopy(job)
                sets = []
                valores = []
                for clave in ("estado", "fin", "duracion", "abiertos",
                              "total_abiertos", "error", "mensaje"):
                    if clave in campos:
                        sets.append(f"{clave} = ?")
                        valor = campos[clave]
                        if clave == "abiertos":
                            valor = json.dumps(valor or [], ensure_ascii=False)
                        valores.append(valor)
                if sets:
                    valores.append(job_id)
                    try:
                        db.ejecutar(
                            f"UPDATE escaneos SET {', '.join(sets)} WHERE id = ?",
                            tuple(valores),
                        )
                    except Exception:
                        pass
                return copia
    return None


def _obtener_job(job_id):
    with _lock:
        for job in _jobs:
            if job["id"] == job_id:
                return copy.deepcopy(job)
    return None


def listar_escaneos(limite=20, tipo=None):
    with _lock:
        salida = []
        for job in _jobs:
            if tipo and job["tipo"] != tipo:
                continue
            salida.append(copy.deepcopy(job))
            if len(salida) >= limite:
                break
        return salida


def hay_escaneo_local_activo():
    """True si hay un Nmap lanzado por el propio panel en curso o recién terminado."""
    with _lock:
        activo = any(job["tipo"] == "nmap" and job["estado"] == "en_curso"
                     and job["objetivo"] in OBJETIVOS_PERMITIDOS
                     for job in _jobs)
        return activo or (time.time() - _ultimo_fin_local <= 2.0)


def limpiar():
    with _lock:
        _jobs.clear()
        try:
            db.ejecutar("DELETE FROM escaneos")
        except Exception:
            pass


def _resumen_abiertos(puertos_abiertos, limite=12):
    return [p["puerto"] for p in puertos_abiertos[:limite]]


def iniciar_escaneo_nmap(objetivo="127.0.0.1", puertos="1-2000"):
    objetivo, puertos_norm, _ = _validar(objetivo, puertos)
    if not shutil.which("nmap"):
        raise RuntimeError("Nmap no está instalado en el sistema")
    job = _nuevo_job("nmap", objetivo, puertos_norm)
    registro.agregar_evento(
        "nmap", "info", "Escaneo Nmap iniciado",
        f"Escaneo Nmap lanzado contra {objetivo} en los puertos {puertos_norm}.",
        detalles={"job_id": job["id"], "objetivo": objetivo, "puertos": puertos_norm},
    )
    hilo = threading.Thread(target=_ejecutar_nmap, args=(job["id"], objetivo, puertos_norm),
                            daemon=True, name=f"nmap-{job['id']}")
    hilo.start()
    return job


def _ejecutar_nmap(job_id, objetivo, puertos):
    inicio = time.time()
    cmd = ["nmap", "-sT", "-Pn", "-n", "--host-timeout", "90s",
           "-oX", "-", "-p", puertos, objetivo]
    try:
        resultado = subprocess.run(
            cmd, capture_output=True, text=True, timeout=120,
            check=False,
        )
        if resultado.returncode != 0 and not resultado.stdout.strip():
            raise RuntimeError((resultado.stderr or "Nmap falló").strip()[:200])
        raiz = ET.fromstring(resultado.stdout)
        abiertos = []
        for nodo in raiz.findall(".//port"):
            estado = nodo.find("state")
            if estado is None or estado.get("state") != "open":
                continue
            puerto = int(nodo.get("portid"))
            servicio_nodo = nodo.find("service")
            servicio = (servicio_nodo.get("name") if servicio_nodo is not None else None) \
                or nombre_servicio(puerto)
            banner = SERVICIOS_SIMULADOS.get(puerto, b"")
            abiertos.append({
                "puerto": puerto,
                "servicio": servicio,
                "banner": limpiar_texto(banner, 80),
            })
        abiertos.sort(key=lambda p: p["puerto"])
        fin = time.time()
        duracion = round(fin - inicio, 2)
        _actualizar_job(
            job_id, estado="completada", fin=fin, duracion=duracion,
            abiertos=abiertos[:150], total_abiertos=len(abiertos),
            mensaje=f"{len(abiertos)} puertos abiertos encontrados",
        )
        registro.agregar_evento(
            "nmap", "info", "Escaneo Nmap completado",
            f"{objetivo}: {len(abiertos)} puertos abiertos en {puertos} ({duracion:.1f}s).",
            detalles={
                "job_id": job_id,
                "objetivo": objetivo,
                "puertos": puertos,
                "total_abiertos": len(abiertos),
                "abiertos": _resumen_abiertos(abiertos, 20),
                "duracion": duracion,
            },
        )
    except Exception as exc:
        fin = time.time()
        _actualizar_job(
            job_id, estado="error", fin=fin, duracion=round(fin - inicio, 2),
            error=str(exc)[:240], mensaje="El escaneo falló",
        )
        registro.agregar_evento(
            "nmap", "media", "Escaneo Nmap fallido",
            f"No se pudo completar el escaneo de {objetivo}: {str(exc)[:160]}",
            detalles={"job_id": job_id, "error": str(exc)[:240]},
        )
