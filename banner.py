import os
import shutil
import sys
import time

RESET = "\x1b[0m"

# Paleta Nocturnet (colores ligeros)
CYAN = (56, 232, 255)
BLUE = (91, 140, 255)
VIOLET = (167, 139, 250)
AMBER = (255, 179, 71)
ICE = (216, 248, 255)
MUTED = (138, 155, 184)
SOFT = (183, 199, 224)

DRAGON = r"""
                              ______________
                        ,===:'.,            `-._
Art by                       `:.`---.__         `-._
 nocturne-cybersecurity        `:.     `--.         `.
                                 \.        `.         `.
                         (,,(,    \.         `.   ____,-`.,
                      (,'     `/   \.   ,--.___`.'        
                  ,  ,'  ,--.  `,   \.;'         `         
                   `{D, {    \  :    \;                    
                     V,,'    /  /    //                    
                     j;;    /  ,' ,-//.    ,---.      ,    
                     \;'   /  ,' /  _  \  /  _  \   ,'/    
                           \   `'  / \  `'  / \  `.' /     
                            `.___,'   `.__,'   `.__,'
""".strip("\n")

# Fuente de bloques 7x7 (más alta y gruesa)
LETRAS = {
    "N": [
        "██   ██",
        "██   ██",
        "███  ██",
        "████ ██",
        "██ ████",
        "██  ███",
        "██   ██",
    ],
    "O": [
        " █████ ",
        "██   ██",
        "██   ██",
        "██   ██",
        "██   ██",
        "██   ██",
        " █████ ",
    ],
    "C": [
        " ██████",
        "██     ",
        "██     ",
        "██     ",
        "██     ",
        "██     ",
        " ██████",
    ],
    "T": [
        "███████",
        "  ███  ",
        "  ███  ",
        "  ███  ",
        "  ███  ",
        "  ███  ",
        "  ███  ",
    ],
    "U": [
        "██   ██",
        "██   ██",
        "██   ██",
        "██   ██",
        "██   ██",
        "██   ██",
        " █████ ",
    ],
    "R": [
        "██████ ",
        "██   ██",
        "██   ██",
        "██████ ",
        "██ ██  ",
        "██  ██ ",
        "██   ██",
    ],
    "E": [
        "███████",
        "██     ",
        "██     ",
        "██████ ",
        "██     ",
        "██     ",
        "███████",
    ],
}

TAGLINE = "FIREWALL  ·  PUERTOS SIMULADOS  ·  DETECCIÓN DE ESCANEOS  ·  IA & BOTS"


def _color_enabled() -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    return sys.stdout.isatty()


def _rgb(rgb, bold=False):
    r, g, b = rgb
    return f"\x1b[{1 if bold else 0};38;2;{r};{g};{b}m"


def _interp(stops, t):
    """Interpola un color entre una lista de paradas [(pos, (r,g,b)), ...]."""
    for (p0, c0), (p1, c1) in zip(stops, stops[1:]):
        if t <= p1:
            f = 0.0 if p1 == p0 else (t - p0) / (p1 - p0)
            return tuple(round(a + (b - a) * f) for a, b in zip(c0, c1))
    return stops[-1][1]


# Paleta cíclica para el degradado animado (vuelve suavemente al cian)
PALETA_CICLICA = [
    (0.0, CYAN),
    (1 / 3, BLUE),
    (2 / 3, VIOLET),
    (1.0, CYAN),
]


def _color_ciclico(t):
    """Color RGB real en un ciclo continuo cian -> azul -> violeta -> cian."""
    return _interp(PALETA_CICLICA, t % 1.0)


def _wordmark():
    alto = len(next(iter(LETRAS.values())))
    filas = [""] * alto
    for i, letra in enumerate("NOCTURNET"):
        glifo = LETRAS[letra]
        for f in range(alto):
            filas[f] += (" " if i else "") + glifo[f]
    return filas


def _construir_lineas(con_color=True, fase=0.0):
    """Devuelve (lineas, inicio_anim, fin_anim).

    inicio_anim..fin_anim es el bloque (wordmark + separador) que se
    redibuja en cada frame de la animación.
    """
    dragon_filas = [l.rstrip() for l in DRAGON.split("\n")]
    wordmark = _wordmark()
    ancho = max(
        max(len(l) for l in dragon_filas),
        max(len(l) for l in wordmark),
        len(TAGLINE),
    )

    stops = [(0.0, CYAN), (0.5, BLUE), (1.0, VIOLET)]
    out = [""]

    # Dragón con degradado vertical + créditos en color suave
    dragon_ancho = max(len(l) for l in dragon_filas)
    margen_dragon = " " * max(0, (ancho - dragon_ancho) // 2)
    for i, fila in enumerate(dragon_filas):
        t = i / max(1, len(dragon_filas) - 1)
        base = _interp(stops, t)
        es_credito = fila.startswith("Art by") or fila.startswith(" nocturne-cybersecurity")
        if not con_color:
            out.append(margen_dragon + fila)
            continue
        coloreada = []
        for ch in fila:
            if es_credito:
                coloreada.append(_rgb(MUTED) + ch + RESET)
            elif ch in "@o":
                coloreada.append(_rgb(AMBER, bold=True) + ch + RESET)
            elif ch in "Vv":
                coloreada.append(_rgb(ICE, bold=True) + ch + RESET)
            else:
                coloreada.append(_rgb(base) + ch + RESET)
        out.append(margen_dragon + "".join(coloreada))

    out.append("")

    # Wordmark NOCTURNET: RGB real animado (cian -> azul -> violeta -> ...)
    inicio_anim = len(out)
    for fila in wordmark:
        if not con_color:
            out.append(" " * max(0, (ancho - len(fila)) // 2) + fila)
            continue
        coloreada = []
        for x, ch in enumerate(fila):
            if ch == " ":
                coloreada.append(" ")
            else:
                t = (x / max(1, len(fila) - 1)) + fase
                coloreada.append(_rgb(_color_ciclico(t), bold=True) + ch + RESET)
        out.append(" " * max(0, (ancho - len(fila)) // 2) + "".join(coloreada))

    out.append("")

    # Línea separadora con el mismo RGB animado
    sep = "━" * min(ancho, 71)
    if con_color:
        sep = "".join(
            _rgb(_color_ciclico((x / max(1, len(sep) - 1)) + fase)) + ch + RESET
            for x, ch in enumerate(sep)
        )
    out.append(" " * max(0, (ancho - min(ancho, 71)) // 2) + sep)
    fin_anim = len(out) - 1
    out.append("")

    # Tagline
    if con_color:
        tag = "".join(
            (_rgb(CYAN, bold=True) if ch == "·" else _rgb(SOFT)) + ch + RESET
            for ch in TAGLINE
        )
    else:
        tag = TAGLINE
    out.append(" " * max(0, (ancho - len(TAGLINE)) // 2) + tag)
    out.append("")

    return out, inicio_anim, fin_anim


def construir_banner(con_color=True, fase=0.0):
    lineas, _, _ = _construir_lineas(con_color=con_color, fase=fase)
    return "\n".join(lineas)


def _soporta_animacion() -> bool:
    if not _color_enabled():
        return False
    if os.environ.get("TERM", "") == "dumb":
        return False
    return True


def mostrar_banner():
    print(construir_banner(con_color=_color_enabled()))


def _tamano_terminal():
    try:
        size = shutil.get_terminal_size()
        return size.columns, size.lines
    except Exception:
        return 80, 24


def _esperar():
    """Mantiene el programa activo hasta Ctrl+C (sin animar)."""
    while True:
        time.sleep(1)


def animar_banner(lineas_abajo=0, intervalo=0.07, paso=0.012):
    """Anima el color del wordmark en el sitio hasta Ctrl+C.

    lineas_abajo: líneas impresas debajo del banner antes de llamar aquí.
    Si la terminal no soporta la animación o es demasiado pequeña (las
    líneas se partirían y el cursor se desalinearía), mantiene el programa
    en espera sin animar.
    """
    if not _soporta_animacion():
        _esperar()
        return

    lineas, ini, fin = _construir_lineas(con_color=True, fase=0.0)
    total = len(lineas)
    planas, _, _ = _construir_lineas(con_color=False, fase=0.0)
    ancho = max(len(l) for l in planas)

    # Distancia desde el cursor (debajo de todo) hasta la primera línea del wordmark
    subir = (total - ini) + lineas_abajo
    # Distancia desde la última línea del bloque redibujado hasta el cursor original
    bajar = (total + lineas_abajo) - fin

    columnas, filas = _tamano_terminal()
    if columnas <= ancho or filas < subir + 1:
        _esperar()
        return

    out = sys.stdout
    out.write("\x1b[?25l")  # oculta el cursor
    out.flush()
    fase = 0.0
    try:
        while True:
            columnas, filas = _tamano_terminal()
            if columnas <= ancho or filas < subir + 1:
                break  # terminal redimensionada: congelamos la animación
            lineas, _, _ = _construir_lineas(con_color=True, fase=fase)
            bloque = "\n".join(lineas[ini:fin + 1])
            out.write(f"\x1b[{subir}A\r{bloque}\x1b[{bajar}B\r")
            out.flush()
            fase = (fase + paso) % 1.0
            time.sleep(intervalo)
    finally:
        out.write("\x1b[?25h")  # vuelve a mostrar el cursor
        out.flush()

    _esperar()


if __name__ == "__main__":
    mostrar_banner()
    try:
        animar_banner()
    except KeyboardInterrupt:
        print()
