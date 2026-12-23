"""Abre en UFW únicamente los puertos señuelo activos del honeypot.

Las reglas se agrupan en perfiles de aplicación propios
(«Nocturnet Honeypot N») para no modificar las reglas existentes del sistema
(SSH, Apache, panel, etc.). El resto del tráfico sigue cayendo en la política
por defecto de UFW (DROP). Requiere ejecutar Nocturnet con root/sudo; si no,
se omite sin afectar al honeypot. Las reglas se retiran al detener el proceso.
"""

import ipaddress
import os
import re
import shutil
import subprocess
import threading

PREFIJO = "Nocturnet Honeypot"
COMENTARIO = "nocturnet-honeypot"
MAX_PERFIL = 1000      # UFW limita el campo ports de un perfil a 1024 caracteres
MAX_MULTIPORT = 15     # límite de iptables multiport (un rango cuenta como 2)

ARCHIVO_PERFILES = os.environ.get(
    "NOCTURNET_UFW_PERFILES", "/etc/ufw/applications.d/nocturnet")
RUTA_REGLAS_V4 = os.environ.get(
    "NOCTURNET_UFW_RULES", "/etc/ufw/user.rules")
RUTA_REGLAS_V6 = os.environ.get(
    "NOCTURNET_UFW_RULES6", "/etc/ufw/user6.rules")
UFW_BIN = os.environ.get("NOCTURNET_UFW_BIN") or shutil.which("ufw") or "ufw"

_lock = threading.RLock()
_estado = {
    "activo": False,
    "motivo": "Sin inicializar",
    "puertos": 0,
    "perfiles": 0,
}


def estado():
    with _lock:
        return dict(_estado)


def _poner_estado(activo, motivo, puertos=0, perfiles=0):
    _estado.update({
        "activo": bool(activo),
        "motivo": str(motivo),
        "puertos": int(puertos),
        "perfiles": int(perfiles),
    })
    return estado()


def _es_root():
    return os.geteuid() == 0


def marcar_error(mensaje):
    """Registra un fallo de sincronización sin lanzar excepciones."""
    with _lock:
        return _poner_estado(False, str(mensaje)[:180])


def _ufw_disponible():
    return os.path.isfile(UFW_BIN) or shutil.which(UFW_BIN) is not None


def _ejecutar(args):
    env = dict(os.environ, LC_ALL="C", LANG="C")
    try:
        res = subprocess.run(
            [UFW_BIN] + list(args), capture_output=True, text=True,
            timeout=25, env=env, check=False,
        )
        return res.returncode, (res.stdout or "").strip(), (res.stderr or "").strip()
    except Exception as exc:
        return 127, "", str(exc)


def _ufw_estado():
    """Devuelve (activo, deniega_entrante) consultando UFW una sola vez."""
    rc, out, _ = _ejecutar(["status", "verbose"])
    if rc != 0:
        return False, False
    texto_out = out.lower()
    activo = "status: active" in texto_out
    deniega = False
    for linea in out.splitlines():
        texto = linea.strip().lower()
        if texto.startswith("default:"):
            deniega = ("deny (incoming)" in texto
                       or "reject (incoming)" in texto)
            break
    return activo, deniega


def _ufw_activo():
    return _ufw_estado()[0]


def _ufw_default_deniega():
    return _ufw_estado()[1]


def _host_expuesto(host):
    texto = str(host or "").strip().lower().strip("[]")
    if texto in ("localhost", "::1", "127.0.0.1"):
        return False
    try:
        addr = ipaddress.ip_address(texto)
    except ValueError:
        return True
    return not addr.is_loopback


def _chunks_puertos(puertos):
    """Comprime puertos en rangos y los agrupa en bloques multiport válidos."""
    limpios = sorted({int(p) for p in puertos if 1 <= int(p) <= 65535})
    if not limpios:
        return []
    rangos = []
    ini = prev = limpios[0]
    for p in limpios[1:]:
        if p == prev + 1:
            prev = p
            continue
        rangos.append((ini, prev))
        ini = prev = p
    rangos.append((ini, prev))

    chunks = []
    actual = []
    peso = 0
    for a, b in rangos:
        spec = f"{a}:{b}" if a != b else str(a)
        w = 2 if a != b else 1
        if actual and peso + w > MAX_MULTIPORT:
            chunks.append(",".join(actual))
            actual = []
            peso = 0
        actual.append(spec)
        peso += w
    if actual:
        chunks.append(",".join(actual))
    return chunks


def _construir_perfiles(chunks):
    """Empaqueta bloques multiport en perfiles UFW de como máximo 1000 chars.

    UFW exige que cada entrada del campo ``ports`` lleve protocolo explícito
    cuando incluye comas o rangos (p. ej. ``80,443/tcp``); por eso cada bloque
    se termina en ``/tcp`` antes de calcular el tamaño del perfil.
    """
    if not chunks:
        return []
    entradas = [f"{chunk}/tcp" for chunk in chunks]
    grupos = []
    actual = []
    largo = 0
    for entrada in entradas:
        extra = len(entrada) + (1 if actual else 0)
        if actual and largo + extra > MAX_PERFIL:
            grupos.append(actual)
            actual = []
            largo = 0
            extra = len(entrada)
        actual.append(entrada)
        largo += extra
    if actual:
        grupos.append(actual)
    return [
        (f"{PREFIJO} {i}", "|".join(partes))
        for i, partes in enumerate(grupos, 1)
    ]


def _render_perfiles(perfiles):
    lineas = []
    for i, (nombre, valor) in enumerate(perfiles, 1):
        lineas.extend([
            f"[{nombre}]",
            f"title=Nocturnet honeypot decoy ports (group {i})",
            "description=TCP decoy ports opened by Nocturnet (managed automatically)",
            f"ports={valor}",
            "",
        ])
    return "\n".join(lineas)


def _leer_perfiles_archivo():
    nombres = set()
    contenido = None
    try:
        with open(ARCHIVO_PERFILES, "r", encoding="utf-8") as f:
            contenido = f.read()
    except OSError:
        return nombres, contenido
    for linea in contenido.splitlines():
        m = re.match(r"^\s*\[([^\]]+)\]\s*$", linea)
        if m and m.group(1).startswith(PREFIJO + " "):
            nombres.add(m.group(1).strip())
    return nombres, contenido


def _nombres_en_reglas():
    nombres = set()
    patron = re.compile(
        r"Nocturnet(?:%20| )Honeypot(?:%20| )(\d+)", re.IGNORECASE)
    for ruta in (RUTA_REGLAS_V4, RUTA_REGLAS_V6):
        try:
            with open(ruta, "r", encoding="utf-8", errors="replace") as f:
                texto = f.read()
        except OSError:
            continue
        for numero in patron.findall(texto):
            nombres.add(f"{PREFIJO} {numero}")
    return nombres


def _escribir_perfiles(contenido):
    directorio = os.path.dirname(ARCHIVO_PERFILES)
    if directorio:
        os.makedirs(directorio, exist_ok=True)
    nombre_archivo = os.path.basename(ARCHIVO_PERFILES)
    # El archivo temporal empieza por '.' para que UFW lo ignore si el proceso
    # se interrumpe entre la escritura y el reemplazo atómico.
    tmp = os.path.join(
        directorio or ".", f".{nombre_archivo}.tmp.{os.getpid()}")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(contenido)
    try:
        os.chmod(tmp, 0o644)
    except OSError:
        pass
    os.replace(tmp, ARCHIVO_PERFILES)


def _perfiles_temporales_para_borrar(nombres_faltantes, contenido_previo):
    """Define perfiles ausentes para que UFW pueda borrar sus reglas viejas."""
    partes = [contenido_previo or ""]
    for nombre in sorted(nombres_faltantes):
        if f"[{nombre}]" in (contenido_previo or ""):
            continue
        partes.append(
            f"\n[{nombre}]\ntitle=Nocturnet cleanup\n"
            "description=Temporary profile for removing stale Nocturnet rules\n"
            "ports=1/tcp\n"
        )
    return "\n".join(partes).lstrip("\n")


def _borrar_perfiles_locked(nombres, contenido_previo):
    if not nombres:
        return
    definidos, _ = _leer_perfiles_archivo()
    faltantes = set(nombres) - definidos
    if faltantes:
        try:
            _escribir_perfiles(
                _perfiles_temporales_para_borrar(faltantes, contenido_previo))
        except OSError:
            pass
    for nombre in sorted(nombres):
        _ejecutar(["--force", "delete", "allow", nombre])


def _limpiar_locked():
    previos, contenido = _leer_perfiles_archivo()
    en_reglas = _nombres_en_reglas()
    nombres = previos | en_reglas
    if nombres:
        _borrar_perfiles_locked(nombres, contenido)
    try:
        os.remove(ARCHIVO_PERFILES)
    except OSError:
        pass


def limpiar():
    """Retira las reglas y perfiles UFW gestionados por Nocturnet."""
    with _lock:
        if not _es_root() or not _ufw_disponible():
            return _poner_estado(False, "Sin permisos para retirar reglas UFW")
        _limpiar_locked()
        return _poner_estado(False, "Reglas UFW retiradas")


def sincronizar(puertos, host="0.0.0.0"):
    """Sincroniza UFW para permitir solo los puertos señuelo indicados."""
    with _lock:
        if not _host_expuesto(host):
            if _es_root() and _ufw_disponible():
                previos, _ = _leer_perfiles_archivo()
                if previos or _nombres_en_reglas():
                    _limpiar_locked()
            return _poner_estado(
                False, "Solo localhost: no se abren puertos en UFW")

        limpios = sorted({int(p) for p in puertos if 1 <= int(p) <= 65535})
        if not limpios:
            if _es_root() and _ufw_disponible():
                _limpiar_locked()
            return _poner_estado(False, "Sin puertos señuelo activos")

        if not _es_root():
            return _poner_estado(
                False, "Ejecuta Nocturnet con sudo para abrir los puertos en UFW",
                len(limpios))
        if not _ufw_disponible():
            return _poner_estado(False, "UFW no está instalado", len(limpios))
        activo, deniega = _ufw_estado()
        if not activo or not deniega:
            # Si quedaron reglas propias de una ejecución anterior, retirarlas
            # para no dejar puertos permitidos cuando no podemos sincronizar.
            previos, _ = _leer_perfiles_archivo()
            if previos or _nombres_en_reglas():
                _limpiar_locked()
            if not activo:
                return _poner_estado(
                    False, "UFW no está activo", len(limpios))
            return _poner_estado(
                False, "UFW no deniega el tráfico entrante por defecto",
                len(limpios))

        chunks = _chunks_puertos(limpios)
        perfiles = _construir_perfiles(chunks)
        deseados = [nombre for nombre, _ in perfiles]
        contenido_nuevo = _render_perfiles(perfiles)

        previos, contenido_previo = _leer_perfiles_archivo()
        en_reglas = _nombres_en_reglas()

        if (contenido_previo == contenido_nuevo
                and all(n in en_reglas for n in deseados)
                and not (previos - set(deseados))
                and not (en_reglas - set(deseados))):
            return _poner_estado(
                True, "Reglas UFW ya sincronizadas", len(limpios), len(deseados))

        # Borrar reglas anteriores propias (usando las definiciones antiguas).
        if previos or en_reglas:
            _borrar_perfiles_locked(previos | en_reglas, contenido_previo)

        try:
            _escribir_perfiles(contenido_nuevo)
        except OSError as exc:
            return _poner_estado(
                False, f"No se pudo escribir el perfil UFW: {exc}", len(limpios))

        fallos = []
        for nombre in deseados:
            rc, out, err = _ejecutar(
                ["allow", nombre, "comment", COMENTARIO])
            if rc != 0:
                fallos.append(f"{nombre}: {err or out}")
        if fallos:
            # No dejar reglas a medias: retirar lo que se haya podido añadir.
            for nombre in deseados:
                _ejecutar(["--force", "delete", "allow", nombre])
            try:
                os.remove(ARCHIVO_PERFILES)
            except OSError:
                pass
            return _poner_estado(
                False, "UFW rechazó las reglas: " + "; ".join(fallos)[:180],
                len(limpios))

        return _poner_estado(
            True, "Puertos señuelo permitidos en UFW",
            len(limpios), len(deseados))
