"use strict";

/* ============================================================
   Nocturnet · Security Center — lógica del dashboard
   ============================================================ */

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const SEV_LABEL = { info: "Info", baja: "Baja", media: "Media", alta: "Alta", critica: "Crítica" };

const TIPO_INFO = {
    conexion: { label: "Conexión", icon: "globe", cls: "green" },
    escaneo: { label: "Escaneo", icon: "radar", cls: "cyan" },
    nmap: { label: "Nmap", icon: "radar", cls: "cyan" },
    bot: { label: "Bot", icon: "bot", cls: "violet" },
    hack: { label: "Hacking", icon: "terminal", cls: "red" },
    respuesta: { label: "Respuesta", icon: "ban", cls: "amber" },
    proteccion: { label: "Bloqueo", icon: "lock", cls: "orange" },
    sistema: { label: "Sistema", icon: "server", cls: "muted" },
    ips: { label: "IPS", icon: "filter", cls: "red" },
    ddos: { label: "DDoS", icon: "zap", cls: "red" },
    ngfw: { label: "NGFW", icon: "firewall", cls: "cyan" },
    webfilter: { label: "Filtro web", icon: "globe", cls: "cyan" },
    vpn: { label: "VPN", icon: "key", cls: "violet" },
};

const VISTAS = {
    panel: { title: "Panel de control", sub: "Resumen de la actividad detectada" },
    alertas: { title: "Alertas de seguridad", sub: "Detecciones del motor ordenadas por severidad" },
    escaneos: { title: "Escaneos", sub: "Escaneos Nmap y barridos de puertos detectados" },
    bots: { title: "Bots y tráfico automatizado", sub: "Crawlers, buscadores y herramientas automatizadas" },
    hacking: { title: "Intentos de hacking", sub: "Payloads maliciosos, exploits y fuerza bruta" },
    proteccion: { title: "Protección", sub: "Firewall, bloqueos y respuestas automáticas" },
    ngfw: { title: "NGFW", sub: "Firewall de nueva generación: filtrado, IPS, DPI, NAT, VPN y auditoría" },
    discord: { title: "Discord", sub: "Bot de alertas mediante webhook saliente" },
};

const LIMITE_LISTA = 150;

const estado = {
    data: null,
    vista: "panel",
    filtroAlertas: "activa",
    cache: {},
    polling: false,
    ocupado: {},
    ngfwTab: "resumen",
    ngfw: null,
    ngfwCargando: false,
    ngfwForms: false,
    discordTimer: 0,
    discordForms: false,
    auditoria: {
        items: [], total: 0, mostrar: 100, firma: "", cargando: false, rev: 0,
        filtros: { accion: "", etapa: "", q: "" },
    },
    listas: {
        alertas: { items: [], total: 0, mostrar: LIMITE_LISTA, firma: "", cargando: false, rev: 0 },
        bots: { items: [], total: 0, mostrar: LIMITE_LISTA, firma: "", cargando: false, rev: 0 },
        hacks: { items: [], total: 0, mostrar: LIMITE_LISTA, firma: "", cargando: false, rev: 0 },
        escaneos: { items: [], total: 0, mostrar: LIMITE_LISTA, firma: "", cargando: false, rev: 0 },
        respuestas: { items: [], total: 0, mostrar: LIMITE_LISTA, firma: "", cargando: false, rev: 0 },
    },
};

/* ------------------------------------------------------------ helpers */
function esc(v) {
    return String(v ?? "").replace(/[&<>"']/g, (c) => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[c]));
}

function icon(name, cls = "") {
    return `<svg class="icon ${cls}" aria-hidden="true"><use href="#i-${name}"></use></svg>`;
}

function fmt(n) {
    return Number(n || 0).toLocaleString("es-ES");
}

function fmtBytes(n) {
    n = Number(n || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function setText(id, value) {
    const el = document.getElementById(id);
    if (el) el.textContent = value;
}

function sevLabel(s) {
    return SEV_LABEL[s] || "Info";
}

function tipoInfo(tipo) {
    return TIPO_INFO[tipo] || TIPO_INFO.sistema;
}

function iconoAlerta(tipo) {
    return (TIPO_INFO[tipo] || { icon: "alert" }).icon;
}

function pintar(key, html, el) {
    if (!el) return;
    if (estado.cache[key] === html) return;
    estado.cache[key] = html;
    el.innerHTML = html;
}

function emptyHtml(iconName, texto) {
    return `<div class="empty">${icon(iconName)}<span>${esc(texto)}</span></div>`;
}

function fmtUptime(seg) {
    seg = Math.max(0, Math.floor(seg || 0));
    const h = Math.floor(seg / 3600);
    const m = Math.floor((seg % 3600) / 60);
    const s = seg % 60;
    if (h) return `${h}h ${String(m).padStart(2, "0")}m`;
    if (m) return `${m}m ${String(s).padStart(2, "0")}s`;
    return `${s}s`;
}

function fmtRestante(hasta) {
    if (!hasta) return "Permanente";
    const seg = Math.max(0, Math.floor(hasta - Date.now() / 1000));
    const m = Math.floor(seg / 60);
    const s = seg % 60;
    return `${m}:${String(s).padStart(2, "0")}`;
}

function toast(msg, tipo = "info") {
    const cont = $("#toasts");
    if (!cont) return;
    const el = document.createElement("div");
    el.className = `toast ${tipo}`;
    el.innerHTML = `${icon(tipo === "error" ? "alert" : "check")}<span>${esc(msg)}</span>`;
    cont.appendChild(el);
    setTimeout(() => {
        el.classList.add("out");
        setTimeout(() => el.remove(), 60);
    }, 3200);
}

/* ------------------------------------------------------------ tema */
function temaActual() {
    return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
}

function aplicarTema(tema, guardar = true) {
    tema = tema === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", tema);
    if (guardar) {
        try { localStorage.setItem("nocturnet-theme", tema); } catch (e) { /* sin almacenamiento */ }
    }
    const btn = $("#btn-tema");
    if (btn) {
        const texto = tema === "dark" ? "Cambiar a tema claro" : "Cambiar a tema oscuro";
        btn.innerHTML = icon(tema === "dark" ? "sun" : "moon");
        btn.title = texto;
        btn.setAttribute("aria-label", texto);
    }
}

/* ------------------------------------------------------------ API */
async function api(ruta, opciones) {
    const res = await fetch(ruta, opciones);
    let data = null;
    try {
        data = await res.json();
    } catch (e) {
        throw new Error(`Respuesta inválida del servidor (${res.status})`);
    }
    if (!res.ok || data.ok === false) {
        throw new Error(data.error || `Error ${res.status}`);
    }
    return data;
}

function post(ruta, body) {
    return api(ruta, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body || {}),
    });
}

/* ------------------------------------------------------------ polling */
async function refrescar() {
    if (estado.polling) return;
    estado.polling = true;
    try {
        const data = await api("/api/estado");
        estado.data = data;
        render(data);
    } catch (e) {
        // Sin mensajes de estado en la interfaz: se reintenta en el siguiente ciclo.
    } finally {
        estado.polling = false;
    }
}

/* ------------------------------------------------------------ render principal */
function render(data) {
    renderResumen(data);
    renderCabecera(data);
    renderPanel(data);
    renderAlertasResumen(data);
    renderAlertasLista();
    renderEscaneos(data);
    renderEscaneosLista();
    renderBotsResumen(data);
    renderBotsLista();
    renderHackingResumen(data);
    renderHackingLista();
    renderProteccion(data);
    renderRespuestasLista();
    renderNGFWResumen(data.ngfw);
    renderNGFWAuditoriaStats(data.ngfw);
    renderDiscord(data.discord, false);
    asegurarListas(data);
}

function renderResumen(data) {
    const r = data.resumen;
    const est = data.estadisticas || {};
    setText("stat-eventos", fmt(r.total_eventos));
    setText("stat-eventos-sub", `${fmt(r.ips_unicas)} IPs · ${fmt(r.puertos_unicos)} puertos`);
    setText("stat-alertas", fmt(r.alertas_activas));
    setText("stat-alertas-sub", `${fmt(r.alertas_totales)} alertas históricas`);
    setText("stat-escaneos", fmt(r.escaneos));
    setText("stat-escaneos-sub", `${fmt(r.escaneos_nmap)} tipo Nmap · ${fmt(r.escaneos_generales)} generales`);
    setText("stat-bots", fmt(r.bots));
    setText("stat-bots-sub", `${fmt(est.bots_agresivos)} agresivos · ${fmt(est.bot_ips_unicas)} IPs`);
    setText("stat-hackeos", fmt(r.hackeos));
    setText("stat-hackeos-sub", `${fmt(est.hack_criticos)} críticos · ${fmt(est.hack_ips_unicas)} IPs`);
    setText("stat-bloqueos", fmt(r.bloqueos_activos));
    setText("stat-bloqueos-sub", `${fmt(r.respuestas)} respuestas automáticas`);

    const badge = $("#nav-alertas-badge");
    if (badge) {
        const n = Number(r.alertas_activas || 0);
        badge.hidden = n === 0;
        badge.textContent = n > 99 ? "99+" : String(n);
    }
}

function renderCabecera(data) {
    const r = data.resumen;
    const prot = data.proteccion || {};
    const host = data.servidor && data.servidor.host;
    const interfaz = host === "0.0.0.0" ? "todas las interfaces" : (host || "localhost");
    setText("hero-desc", `Tráfico supervisado en ${interfaz} · ${fmt(r.puertos_senuelo_activos)} puertos señuelo · registros persistidos en SQLite.`);
    setText("hero-puertos", `${fmt(r.puertos_senuelo_activos)} / ${fmt(r.puertos_senuelo_totales)}`);
    setText("hero-uptime", fmtUptime(r.uptime));
    setText("hero-registros", fmt(r.total_eventos));
    const aviso = $("#aviso-proteccion");
    if (aviso) aviso.hidden = !!prot.protegido;
}

/* ------------------------------------------------------------ panel */
function renderPanel(data) {
    const serie = data.serie || [];
    pintar("chart", renderChart(serie), $("#chart-actividad"));
    renderDonut(data);

    const activas = (data.alertas_activas_recientes || []).slice(0, 5);
    const htmlAlertas = activas.length
        ? activas.map((a) => `
            <div class="mini-alert sev-${esc(a.severidad)}" data-goto="alertas" title="Ver alertas">
                <div class="mini-icon">${icon(iconoAlerta(a.tipo))}</div>
                <div class="mini-body">
                    <div class="mini-title">${esc(a.titulo)}</div>
                    <div class="mini-meta">${esc(a.ip || "—")}${a.puerto ? ` · ${esc(a.puerto)}/tcp` : ""} · ${esc(sevLabel(a.severidad))}</div>
                </div>
                <div class="mini-time">${esc(a.hora)}</div>
            </div>`).join("")
        : emptyHtml("shield", "Sin alertas activas");
    pintar("panel-alertas", htmlAlertas, $("#panel-alertas"));

    const topIps = (data.estadisticas.top_ips || []).map((it) => ({
        label: `${it.ip}${it.local ? " (local)" : ""}${it.bloqueada ? " · bloqueada" : ""}`,
        value: it.total,
        fill: it.bloqueada ? "warn" : "",
    }));
    pintar("panel-top-ips", barsHtml(topIps, "globe", "Sin tráfico registrado"), $("#panel-top-ips"));

    const topPuertos = (data.estadisticas.top_puertos || []).map((p) => ({
        label: `${p.puerto}/tcp · ${p.servicio}`,
        value: p.total,
        fill: "violet",
    }));
    pintar("panel-top-puertos", barsHtml(topPuertos, "server", "Sin puertos atacados aún"), $("#panel-top-puertos"));

    pintar("panel-eventos", tablaEventos((data.eventos || []).slice(0, 12)), $("#panel-eventos"));
}

function renderChart(serie) {
    const W = 560, H = 200, padL = 30, padR = 12, padT = 14, padB = 26;
    if (!serie.length) return "";
    const maxRaw = Math.max(1, ...serie.map((b) => Math.max(b.hackeos, b.bots, b.escaneos, b.alertas)));
    const step = maxRaw <= 4 ? 1 : Math.ceil(maxRaw / 4);
    const maxY = step * 4;
    const innerW = W - padL - padR;
    const innerH = H - padT - padB;
    const x = (i) => padL + (serie.length <= 1 ? innerW / 2 : (i * innerW) / (serie.length - 1));
    const y = (v) => padT + innerH * (1 - v / maxY);

    let s = "";
    for (let k = 0; k <= 4; k++) {
        const val = step * k;
        const yy = y(val).toFixed(1);
        s += `<line class="chart-grid" x1="${padL}" y1="${yy}" x2="${W - padR}" y2="${yy}"${k === 0 ? "" : ' stroke-dasharray="3 4"'}/>`;
        s += `<text class="chart-axis" x="${padL - 7}" y="${(y(val) + 3.5).toFixed(1)}" text-anchor="end">${val}</text>`;
    }
    serie.forEach((b, i) => {
        if (i % 6 === 0 || i === serie.length - 1) {
            const esUltimo = i === serie.length - 1;
            const ancla = esUltimo ? "end" : (i === 0 ? "start" : "middle");
            const tx = esUltimo ? W - padR : x(i);
            s += `<text class="chart-axis" x="${tx.toFixed(1)}" y="${H - 8}" text-anchor="${ancla}">${esc(String(b.t).slice(0, 8))}</text>`;
        }
    });
    const lineas = [
        ["hackeos", "hack"],
        ["alertas", "alert"],
        ["escaneos", "scan"],
        ["bots", "bot"],
    ];
    for (const [key, clase] of lineas) {
        const pts = serie.map((b, i) => `${x(i).toFixed(1)},${y(b[key]).toFixed(1)}`).join(" ");
        s += `<polyline class="serie serie-${clase}" points="${pts}"/>`;
        const last = serie[serie.length - 1];
        s += `<circle class="dot-${clase}" cx="${x(serie.length - 1).toFixed(1)}" cy="${y(last[key]).toFixed(1)}" r="3"/>`;
    }
    return s;
}

function renderDonut(data) {
    const ct = data.estadisticas.conteo_tipos || {};
    const items = [
        { label: "Escaneos", value: data.resumen.escaneos || 0, cls: "donut-escaneos", dot: "d-escaneos" },
        { label: "Bots", value: ct.bot || 0, cls: "donut-bots", dot: "d-bots" },
        { label: "Hacking", value: ct.hack || 0, cls: "donut-hack", dot: "d-hack" },
        { label: "Respuestas", value: ct.respuesta || 0, cls: "donut-respuestas", dot: "d-respuestas" },
    ];
    const total = items.reduce((a, b) => a + b.value, 0);
    const C = 2 * Math.PI * 42;
    let offset = 0;
    let svg = `<circle class="donut-track" cx="60" cy="60" r="42"/>`;
    if (total > 0) {
        for (const it of items) {
            if (!it.value) continue;
            const len = (C * it.value) / total;
            svg += `<circle class="donut-seg ${it.cls}" cx="60" cy="60" r="42" stroke-dasharray="${len.toFixed(2)} ${(C - len).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 60 60)"/>`;
            offset += len;
        }
    }
    pintar("donut-svg", svg, $("#chart-donut"));
    setText("donut-total", fmt(total));
    const legend = items.map((it) => `
        <div class="donut-item">
            <i class="${it.dot}"></i>
            <span>${esc(it.label)}</span>
            <b>${fmt(it.value)}</b>
            <small>${total ? Math.round((it.value / total) * 100) : 0}%</small>
        </div>`).join("");
    pintar("donut-legend", legend, $("#donut-legend"));
}

function barsHtml(items, iconName, emptyText) {
    if (!items.length) return emptyHtml(iconName, emptyText || "Sin datos");
    const max = Math.max(1, ...items.map((i) => i.value));
    return items.map((it) => {
        const pct = Math.max(3, (it.value / max) * 100);
        return `
        <div class="bar-row">
            <div class="bar-top">
                <span class="bar-label">${esc(it.label)}</span>
                <span class="bar-val">${esc(it.sub || fmt(it.value))}</span>
            </div>
            <div class="bar-track"><div class="bar-fill ${esc(it.fill || "")}" style="width:${pct.toFixed(1)}%"></div></div>
        </div>`;
    }).join("");
}

function tablaEventos(eventos) {
    if (!eventos.length) return emptyHtml("activity", "Sin eventos todavía");
    const filas = eventos.map((ev) => {
        const ti = tipoInfo(ev.tipo);
        return `
        <tr>
            <td class="col-time">${esc(ev.hora)}</td>
            <td><span class="tag t-${ti.cls}">${icon(ti.icon)}${esc(ti.label)}</span></td>
            <td><span class="badge sev-${esc(ev.severidad)}">${esc(sevLabel(ev.severidad))}</span></td>
            <td class="col-ip">${esc(ev.ip || "—")}</td>
            <td class="col-ip">${ev.puerto ? esc(ev.puerto) + "/tcp" : "—"}</td>
            <td class="col-msg">${esc(ev.mensaje || ev.titulo)}</td>
        </tr>`;
    }).join("");
    return `<table class="data-table">
        <thead><tr><th>Hora</th><th>Tipo</th><th>Severidad</th><th>Origen</th><th>Puerto</th><th>Descripción</th></tr></thead>
        <tbody>${filas}</tbody></table>`;
}

/* ------------------------------------------------------------ listas paginadas */
const LISTAS = {
    alertas: {
        endpoint: () => `/api/alertas?estado=${encodeURIComponent(estado.filtroAlertas)}&limite=${estado.listas.alertas.mostrar}`,
        campo: "alertas",
        render: renderAlertasLista,
        footer: "footer-alertas",
    },
    bots: {
        endpoint: () => `/api/eventos?tipo=bot&limite=${estado.listas.bots.mostrar}`,
        campo: "eventos",
        render: renderBotsLista,
        footer: "footer-bots",
    },
    hacks: {
        endpoint: () => `/api/eventos?tipo=hack&limite=${estado.listas.hacks.mostrar}`,
        campo: "eventos",
        render: renderHackingLista,
        footer: "footer-hacks",
    },
    escaneos: {
        endpoint: () => `/api/eventos?tipo=escaneo,nmap&detectados=1&limite=${estado.listas.escaneos.mostrar}`,
        campo: "eventos",
        render: renderEscaneosLista,
        footer: "footer-escaneos",
    },
    respuestas: {
        endpoint: () => `/api/eventos?tipo=respuesta,sistema,proteccion&limite=${estado.listas.respuestas.mostrar}`,
        campo: "eventos",
        render: renderRespuestasLista,
        footer: "footer-respuestas",
    },
};

function vistaLista(vista) {
    return {
        alertas: "alertas",
        escaneos: "escaneos",
        bots: "bots",
        hacking: "hacks",
        proteccion: "respuestas",
    }[vista] || null;
}

function firmaLista(nombre, data) {
    if (!data) return "";
    const r = data.resumen || {};
    const prot = data.proteccion || {};
    const ar = data.alertas_resumen || {};
    switch (nombre) {
        case "alertas":
            return [r.alertas_totales, r.alertas_activas, ar.activas, ar.criticas, ar.altas, ar.resueltas,
                estado.filtroAlertas, estado.listas.alertas.mostrar].join("|");
        case "bots":
            return [r.bots, estado.listas.bots.mostrar].join("|");
        case "hacks":
            return [r.hackeos, estado.listas.hacks.mostrar].join("|");
        case "escaneos":
            return [r.escaneos, r.escaneos_nmap, r.escaneos_generales,
                estado.listas.escaneos.mostrar].join("|");
        case "respuestas":
            return [r.respuestas, r.bloqueos_activos, prot.protegido ? 1 : 0,
                prot.auto_respuesta ? 1 : 0, estado.listas.respuestas.mostrar].join("|");
        default:
            return "";
    }
}

function asegurarListas(data) {
    const nombre = vistaLista(estado.vista);
    if (!nombre || !data) return;
    const lista = estado.listas[nombre];
    const firma = firmaLista(nombre, data);
    if (lista.firma === firma || lista.cargando) return;
    lista.firma = firma;
    cargarLista(nombre);
}

async function cargarLista(nombre) {
    const lista = estado.listas[nombre];
    const cfg = LISTAS[nombre];
    if (!cfg) return;
    lista.cargando = true;
    try {
        const data = await api(cfg.endpoint());
        lista.items = data[cfg.campo] || [];
        lista.total = Number(data.total || 0);
        lista.rev += 1;
        cfg.render();
        renderFooter(nombre);
    } catch (e) {
        lista.firma = "";
    } finally {
        lista.cargando = false;
    }
}

function renderFooter(nombre) {
    const cfg = LISTAS[nombre];
    const lista = estado.listas[nombre];
    const el = document.getElementById(cfg.footer);
    if (!el) return;
    if (!lista.total) {
        pintar(nombre + "-footer", "", el);
        return;
    }
    const boton = lista.items.length < lista.total
        ? `<button class="btn btn-small btn-ghost" type="button" data-mas="${nombre}">${icon("refresh")}<span>Cargar más</span></button>`
        : "";
    const html = `<span class="list-count">Mostrando ${fmt(lista.items.length)} de ${fmt(lista.total)}</span>${boton}`;
    pintar(nombre + "-footer-" + lista.rev, html, el);
}

function reiniciarLista(nombre, limpiarItems = true) {
    const lista = estado.listas[nombre];
    if (!lista) return;
    lista.mostrar = LIMITE_LISTA;
    lista.firma = "";
    if (limpiarItems) {
        lista.items = [];
        lista.total = 0;
    }
    lista.rev += 1;
}

/* ------------------------------------------------------------ alertas */
function alertaCard(a) {
    const det = a.detalles || {};
    const payload = det.payload || "";
    const extra = [];
    if (det.patron) extra.push(`<span class="meta-chip">${icon("terminal")}${esc(det.patron)}</span>`);
    if (det.bot) extra.push(`<span class="meta-chip">${icon("bot")}${esc(det.bot)}</span>`);
    if (det.total_puertos) extra.push(`<span class="meta-chip">${icon("radar")}${esc(det.total_puertos)} puertos</span>`);
    if (det.intentos) extra.push(`<span class="meta-chip">${icon("zap")}${esc(det.intentos)} intentos</span>`);
    return `
    <article class="alert-card sev-${esc(a.severidad)} ${a.estado === "resuelta" ? "resolved" : ""}">
        <div class="alert-icon">${icon(iconoAlerta(a.tipo))}</div>
        <div class="alert-body">
            <div class="alert-top">
                <span class="badge sev-${esc(a.severidad)}">${esc(sevLabel(a.severidad))}</span>
                <span class="tag t-${(tipoInfo(a.tipo).cls)}">${esc(tipoInfo(a.tipo).label)}</span>
                ${a.repeticiones > 1 ? `<span class="rep">×${esc(a.repeticiones)}</span>` : ""}
                <span class="alert-time">${esc(a.hora)}</span>
            </div>
            <h4>${esc(a.titulo)}</h4>
            <p>${esc(a.descripcion)}</p>
            <div class="alert-meta">
                ${a.ip ? `<span class="meta-chip">${icon("globe")}${esc(a.ip)}</span>` : ""}
                ${a.puerto ? `<span class="meta-chip">${icon("server")}${esc(a.puerto)}/tcp ${esc(a.servicio || "")}</span>` : ""}
                ${extra.join("")}
            </div>
            ${payload ? `<code class="payload">${esc(payload)}</code>` : ""}
            <div class="alert-actions">
                ${a.estado === "activa"
                    ? `<button class="btn btn-small btn-ghost" data-resolver="${esc(a.id)}">${icon("check")}<span>Resolver</span></button>`
                    : `<span class="resolved-tag">${icon("check")}Resuelta</span>`}
            </div>
        </div>
    </article>`;
}

function renderAlertasResumen(data) {
    const ar = data.alertas_resumen || {};
    const stats = [
        { label: "Activas", value: ar.activas || 0, icon: "alert", c: "var(--warning)", sub: "requieren revisión" },
        { label: "Críticas activas", value: ar.criticas || 0, icon: "terminal", c: "var(--danger)", sub: "severidad crítica" },
        { label: "Altas activas", value: ar.altas || 0, icon: "zap", c: "var(--orange)", sub: "severidad alta" },
        { label: "Resueltas", value: ar.resueltas || 0, icon: "check", c: "var(--green)", sub: "histórico" },
    ];
    const htmlStats = stats.map((s) => `
        <div class="mini-stat" style="--c:${s.c}">
            <div class="ms-label">${icon(s.icon)}${esc(s.label)}</div>
            <div class="ms-value">${fmt(s.value)}</div>
            <div class="ms-sub">${esc(s.sub)}</div>
        </div>`).join("");
    pintar("alertas-resumen", htmlStats, $("#alertas-resumen"));
}

function renderAlertasLista() {
    const lista = estado.listas.alertas;
    const filtro = estado.filtroAlertas;
    const html = lista.items.length
        ? lista.items.map(alertaCard).join("")
        : emptyHtml("shield", filtro === "activa" ? "No hay alertas activas" : "No hay alertas para este filtro");
    pintar("lista-alertas-" + lista.rev, html, $("#lista-alertas"));
}

/* ------------------------------------------------------------ escaneos */
function renderEscaneos(data) {
    const jobs = data.escaneos || [];
    const htmlJobs = jobs.length
        ? jobs.map((job) => {
            const abiertos = job.abiertos || [];
            const chips = abiertos.slice(0, 26).map((p) =>
                `<span class="port-chip" title="${esc(p.servicio || "")}${p.banner ? " · " + esc(p.banner) : ""}">${esc(p.puerto)}/${esc(p.servicio || "tcp")}</span>`
            ).join("");
            const mas = abiertos.length > 26 ? `<span class="port-chip more">+${abiertos.length - 26} más</span>` : "";
            const estadoTxt = job.estado === "en_curso" ? "En curso" : job.estado === "completada" ? "Completado" : "Error";
            const iconoEstado = job.estado === "en_curso" ? icon("clock") : job.estado === "completada" ? icon("check") : icon("alert");
            return `
            <div class="job-card">
                <div class="job-head">
                    <span class="badge tipo-nmap">NMAP</span>
                    <span class="job-target mono">${esc(job.objetivo)}</span>
                    <span class="job-ports mono">puertos ${esc(job.puertos)}</span>
                    <span class="job-state ${esc(job.estado)}">${iconoEstado}${estadoTxt}</span>
                </div>
                <div class="job-meta">#${esc(job.id)} · ${esc(job.hora)} · ${job.duracion != null ? esc(job.duracion) + " s · " : ""}${esc(job.mensaje || "")}</div>
                ${job.error ? `<div class="job-error">${esc(job.error)}</div>` : ""}
                ${chips ? `<div class="job-open">${chips}${mas}</div>` : ""}
            </div>`;
        }).join("")
        : emptyHtml("radar", "Aún no has lanzado ningún escaneo");
    pintar("lista-escaneos", htmlJobs, $("#lista-escaneos"));

    const r = data.resumen || {};
    const chipsResumen = `
        <span class="tag t-cyan">${icon("radar")}Nmap: ${fmt(r.escaneos_nmap)}</span>
        <span class="tag t-cyan">${icon("activity")}Generales: ${fmt(r.escaneos_generales)}</span>`;
    pintar("scan-detectados-resumen", chipsResumen, $("#scan-detectados-resumen"));
}

function renderEscaneosLista() {
    const lista = estado.listas.escaneos;
    const detectados = lista.items;
    let htmlTabla;
    if (!detectados.length) {
        htmlTabla = emptyHtml("radar", "Sin escaneos detectados todavía");
    } else {
        const filas = detectados.map((ev) => {
            const d = ev.detalles || {};
            let puertos = "—";
            if (d.total_puertos) puertos = `${d.total_puertos} puertos`;
            else if (Array.isArray(d.abiertos)) puertos = `${d.abiertos.length} abiertos`;
            const ti = tipoInfo(ev.tipo);
            return `
            <tr>
                <td class="col-time">${esc(ev.hora)}</td>
                <td><span class="tag t-${ti.cls}">${icon(ti.icon)}${esc(ti.label)}</span></td>
                <td><span class="badge sev-${esc(ev.severidad)}">${esc(sevLabel(ev.severidad))}</span></td>
                <td class="col-ip">${esc(ev.ip || "—")}</td>
                <td class="col-ip">${esc(puertos)}</td>
                <td class="col-msg">${esc(ev.mensaje || ev.titulo)}</td>
            </tr>`;
        }).join("");
        htmlTabla = `<table class="data-table">
            <thead><tr><th>Hora</th><th>Tipo</th><th>Severidad</th><th>Origen</th><th>Puertos</th><th>Detalle</th></tr></thead>
            <tbody>${filas}</tbody></table>`;
    }
    pintar("tabla-escaneos-" + lista.rev, htmlTabla, $("#tabla-escaneos-detectados"));
}

/* ------------------------------------------------------------ bots */
function renderBotsResumen(data) {
    const est = data.estadisticas || {};
    const stats = [
        { label: "Detecciones de bots", value: data.resumen.bots || 0, icon: "bot", c: "var(--violet)", sub: "total histórico" },
        { label: "Bots agresivos", value: est.bots_agresivos || 0, icon: "zap", c: "var(--danger)", sub: "herramientas de ataque" },
        { label: "IPs únicas", value: est.bot_ips_unicas || 0, icon: "globe", c: "var(--cyan)", sub: "orígenes automatizados" },
        { label: "Tipos distintos", value: est.bot_tipos_unicos || 0, icon: "server", c: "var(--green)", sub: "clientes identificados" },
    ];
    pintar("bots-stats", stats.map((s) => `
        <div class="mini-stat" style="--c:${s.c}">
            <div class="ms-label">${icon(s.icon)}${esc(s.label)}</div>
            <div class="ms-value">${fmt(s.value)}</div>
            <div class="ms-sub">${esc(s.sub)}</div>
        </div>`).join(""), $("#bots-stats"));

    const topIps = (est.top_ips_bot || []).map((it) => ({
        label: it.ip, value: it.total, fill: "violet",
    }));
    pintar("top-ips-bots", barsHtml(topIps, "globe", "Sin orígenes de bots"), $("#top-ips-bots"));

    const topUas = (est.top_ua_bots || []).map((it) => ({
        label: it.ua, value: it.total, fill: "violet",
    }));
    pintar("bots-uas", barsHtml(topUas, "bot", "Sin User-Agents registrados"), $("#bots-uas"));
}

function renderBotsLista() {
    const lista = estado.listas.bots;
    const bots = lista.items;
    const html = bots.length ? bots.map((e) => {
        const d = e.detalles || {};
        const ua = d.user_agent || d.bot || "";
        return `
        <div class="threat-item sev-${esc(e.severidad)}">
            <div class="threat-top">
                <span class="badge sev-${esc(e.severidad)}">${esc(sevLabel(e.severidad))}</span>
                <span class="tag t-violet">${icon("bot")}${esc(d.bot || "Bot")}</span>
                ${d.agresivo ? '<span class="tag t-red">Agresivo</span>' : '<span class="tag t-muted">Crawler</span>'}
                <span class="threat-time">${esc(e.hora)}</span>
            </div>
            <div class="threat-title">${icon("globe")}${esc(e.ip || "—")} <span class="mono" style="color:var(--muted);font-weight:500">→ ${esc(e.puerto)}/tcp ${esc(e.servicio || "")}</span></div>
            <div class="threat-msg">${esc(e.mensaje)}</div>
            <div class="alert-meta">
                ${ua ? `<span class="meta-chip">${icon("globe")}${esc(ua)}</span>` : ""}
                ${d.ruta ? `<span class="meta-chip">${icon("terminal")}${esc(d.ruta)}</span>` : ""}
            </div>
        </div>`;
    }).join("") : emptyHtml("bot", "No se han detectado bots todavía");
    pintar("lista-bots-" + lista.rev, html, $("#lista-bots"));
}

/* ------------------------------------------------------------ hacking */
function renderHackingResumen(data) {
    const est = data.estadisticas || {};
    const patrones = est.hack_patrones || [];
    const stats = [
        { label: "Intentos detectados", value: data.resumen.hackeos || 0, icon: "terminal", c: "var(--danger)", sub: "payloads maliciosos y fuerza bruta" },
        { label: "Críticos", value: est.hack_criticos || 0, icon: "zap", c: "var(--danger)", sub: "explotación / inyección" },
        { label: "IPs atacantes", value: est.hack_ips_unicas || 0, icon: "globe", c: "var(--orange)", sub: "orígenes únicos" },
        { label: "Técnicas distintas", value: est.hack_patrones_unicos ?? patrones.length, icon: "server", c: "var(--warning)", sub: "patrones identificados" },
    ];
    pintar("hack-stats", stats.map((s) => `
        <div class="mini-stat" style="--c:${s.c}">
            <div class="ms-label">${icon(s.icon)}${esc(s.label)}</div>
            <div class="ms-value">${fmt(s.value)}</div>
            <div class="ms-sub">${esc(s.sub)}</div>
        </div>`).join(""), $("#hack-stats"));

    const topPatrones = patrones.map((it) => ({
        label: it.patron, value: it.total, fill: "danger",
    }));
    pintar("hack-patrones", barsHtml(topPatrones, "terminal", "Sin patrones detectados"), $("#hack-patrones"));

    const topIps = (est.top_ips_hack || []).map((it) => ({
        label: it.ip, value: it.total, fill: "danger",
    }));
    pintar("top-ips-hack", barsHtml(topIps, "globe", "Sin IPs atacantes"), $("#top-ips-hack"));
}

function renderHackingLista() {
    const lista = estado.listas.hacks;
    const hacks = lista.items;
    const html = hacks.length ? hacks.map((e) => {
        const d = e.detalles || {};
        return `
        <div class="threat-item sev-${esc(e.severidad)}">
            <div class="threat-top">
                <span class="badge sev-${esc(e.severidad)}">${esc(sevLabel(e.severidad))}</span>
                <span class="tag t-red">${icon("terminal")}${esc(d.patron || e.titulo)}</span>
                <span class="threat-time">${esc(e.hora)}</span>
            </div>
            <div class="threat-title">${icon("globe")}${esc(e.ip || "—")} <span class="mono" style="color:var(--muted);font-weight:500">→ ${esc(e.puerto)}/tcp ${esc(e.servicio || "")}</span></div>
            <div class="threat-msg">${esc(e.mensaje)}</div>
            ${d.payload ? `<code class="payload">${esc(d.payload)}</code>` : ""}
        </div>`;
    }).join("") : emptyHtml("shield", "No se han detectado intentos de hacking");
    pintar("lista-hack-" + lista.rev, html, $("#lista-hack"));
}

/* ------------------------------------------------------------ protección */
function renderProteccion(data) {
    const prot = data.proteccion || {};
    const swProt = $("#sw-protegido");
    const swAuto = $("#sw-auto");
    if (swProt) {
        swProt.classList.toggle("on", !!prot.protegido);
        swProt.setAttribute("aria-checked", prot.protegido ? "true" : "false");
    }
    if (swAuto) {
        swAuto.classList.toggle("on", !!prot.auto_respuesta);
        swAuto.setAttribute("aria-checked", prot.auto_respuesta ? "true" : "false");
    }

    const bloqueos = prot.bloqueos || [];
    const totalBloqueos = Number(prot.total_bloqueados ?? bloqueos.length);
    const auto = bloqueos.filter((b) => b.origen === "auto").length;
    const manual = bloqueos.length - auto;
    const nota = totalBloqueos > bloqueos.length
        ? ` (mostrando las ${fmt(bloqueos.length)} más recientes)`
        : "";
    setText("bloqueos-sub", `${fmt(totalBloqueos)} IPs bloqueadas · ${fmt(auto)} automáticas · ${fmt(manual)} manuales${nota}`);

    let html;
    if (!bloqueos.length) {
        html = emptyHtml("ban", "No hay IPs bloqueadas ahora mismo");
    } else {
        const filas = bloqueos.map((b) => `
            <tr>
                <td class="block-row-ip">${esc(b.ip)}</td>
                <td><span class="badge ${b.origen === "auto" ? "tipo-respuesta" : "tipo-nmap"}">${b.origen === "auto" ? "Automático" : "Manual"}</span></td>
                <td class="block-reason">${esc(b.motivo)}</td>
                <td class="col-time">${esc(b.hora)}</td>
                <td class="expire">${esc(fmtRestante(b.hasta))}</td>
                <td class="col-ip">${esc(b.intentos || 0)}</td>
                <td><button class="btn btn-small btn-ghost" data-desbloquear="${esc(b.ip)}">${icon("x")}<span>Desbloquear</span></button></td>
            </tr>`).join("");
        html = `<div class="table-wrap"><table class="data-table">
            <thead><tr><th>IP</th><th>Origen</th><th>Motivo</th><th>Bloqueada</th><th>Expira</th><th>Intentos</th><th></th></tr></thead>
            <tbody>${filas}</tbody></table></div>`;
    }
    pintar("lista-bloqueos", html, $("#lista-bloqueos"));

    const a = data.almacenamiento || {};
    const info = $("#datos-info");
    if (info) {
        info.textContent = `${fmt(a.eventos)} eventos · ${fmt(a.alertas)} alertas · ${fmtBytes(a.tamano_bytes)}`;
        info.title = a.ruta ? `Base de datos: ${a.ruta}` : "";
    }

    const fw = data.firewall || {};
    const fwInfo = $("#firewall-info");
    if (fwInfo) {
        const motivo = fw.motivo || "—";
        const detalle = fw.puertos
            ? ` · ${fmt(fw.puertos)} puertos${fw.perfiles ? ` · ${fmt(fw.perfiles)} perfiles` : ""}`
            : "";
        fwInfo.textContent = `${motivo}${detalle}`;
        fwInfo.title = fwInfo.textContent;
    }
}

function renderRespuestasLista() {
    const lista = estado.listas.respuestas;
    const eventos = lista.items;
    const html = eventos.length ? eventos.map((e) => {
        const ti = tipoInfo(e.tipo);
        return `
        <div class="threat-item sev-${esc(e.severidad)}">
            <div class="threat-top">
                <span class="badge sev-${esc(e.severidad)}">${esc(sevLabel(e.severidad))}</span>
                <span class="tag t-${ti.cls}">${icon(ti.icon)}${esc(ti.label)}</span>
                <span class="threat-time">${esc(e.hora)}</span>
            </div>
            <div class="threat-title">${esc(e.titulo)}</div>
            <div class="threat-msg">${esc(e.mensaje)}</div>
        </div>`;
    }).join("") : emptyHtml("lock", "Sin actividad de protección todavía");
    pintar("lista-respuestas-" + lista.rev, html, $("#lista-respuestas"));
}

/* ------------------------------------------------------------ Discord / NGFW helpers */
function setVal(id, value) {
    const el = document.getElementById(id);
    if (el && document.activeElement !== el) el.value = value == null ? "" : value;
}

function setSelectVal(id, value) {
    const el = document.getElementById(id);
    if (el && document.activeElement !== el) el.value = value == null ? "" : String(value);
}

function switchVisual(id, on) {
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.toggle("on", !!on);
    el.setAttribute("aria-checked", on ? "true" : "false");
}

function switchLeer(id) {
    const el = document.getElementById(id);
    return !!(el && el.classList.contains("on"));
}

function toggleSwitch(id) {
    const el = document.getElementById(id);
    if (!el) return;
    switchVisual(id, !el.classList.contains("on"));
}

function valor(id) {
    const el = document.getElementById(id);
    return el ? String(el.value || "").trim() : "";
}

function miniStatsHtml(stats) {
    return stats.map((s) => `
        <div class="mini-stat" style="--c:${s.c || "var(--accent)"}">
            <div class="ms-label">${icon(s.icon || "activity")}${esc(s.label)}</div>
            <div class="ms-value">${esc(s.valor ?? fmt(s.value || 0))}</div>
            <div class="ms-sub">${esc(s.sub || "")}</div>
        </div>`).join("");
}

function infoListHtml(items) {
    if (!items.length) return emptyHtml("server", "Sin datos");
    return items.map((it) => `
        <div class="info-row">
            ${icon(it.icon || "server")}
            <div class="info-body">
                <div class="data-title">${esc(it.titulo || it.t || "")}</div>
                <div class="data-sub">${esc(it.sub || it.s || "")}</div>
            </div>
            <span class="tag ${it.cls || (it.on ? "t-green" : "t-muted")}">${esc(it.estado || it.tag || (it.on ? "Activo" : "Inactivo"))}</span>
        </div>`).join("");
}

function auditoriaCard(a) {
    const ok = a.accion === "permitir";
    const destino = `${a.destino || a.ip_destino || "—"}${a.puerto_destino ? ":" + a.puerto_destino : ""}`;
    const origen = `${a.ip_origen || "—"}${a.puerto_origen ? ":" + a.puerto_origen : ""}`;
    return `
    <div class="threat-item ${ok ? "" : "sev-media"}">
        <div class="threat-top">
            <span class="tag ${ok ? "t-green" : "t-red"}">${icon(ok ? "check" : "ban")}${esc(ok ? "Permitir" : "Bloquear")}</span>
            <span class="tag t-muted">${esc(a.etapa || "—")}</span>
            <span class="threat-time">${esc(a.hora || "")}</span>
        </div>
        <div class="threat-title">${esc(origen)} <span class="mono" style="color:var(--muted)">→ ${esc(destino)}</span></div>
        <div class="threat-msg">${esc(a.motivo || "—")}${a.regla ? ` · regla: ${esc(a.regla)}` : ""}${a.dominio ? ` · ${esc(a.dominio)}` : ""}</div>
    </div>`;
}

/* ------------------------------------------------------------ Discord */
function renderDiscord(d, rellenar = false) {
    if (!d) return;
    const activo = !!d.activo;
    const configurado = !!d.configurado;
    const tagEl = $("#discord-estado-tag");
    if (tagEl) {
        const listo = activo && configurado;
        tagEl.className = `tag ${listo ? "t-green" : "t-muted"}`;
        tagEl.innerHTML = `${icon(listo ? "check" : "alert")}${listo ? "Activo" : (configurado ? "Inactivo" : "Sin webhook")}`;
    }
    const aviso = $("#discord-aviso");
    if (aviso) aviso.hidden = !!(activo && configurado);
    if (rellenar || !estado.discordForms) {
        estado.discordForms = true;
        switchVisual("sw-discord-activo", activo);
        setSelectVal("discord-severidad", d.severidad_minima || "alta");
        setVal("discord-nombre", d.nombre || "");
        const wh = $("#discord-webhook");
        if (wh) {
            wh.value = "";
            wh.placeholder = d.webhook ? d.webhook : "https://discord.com/api/webhooks/…";
        }
        const hint = $("#discord-webhook-hint");
        if (hint) {
            hint.textContent = d.webhook
                ? `Webhook actual: ${d.webhook}. Deja el campo vacío para conservarlo.`
                : "Pega la URL del webhook del canal de Discord. El token se muestra enmascarado.";
        }
    }
    const st = d.estadisticas || {};
    const stats = [
        { label: "Encolados", value: st.encolados || 0, icon: "send", c: "var(--cyan)", sub: "notificaciones recibidas" },
        { label: "Enviados", value: st.enviados || 0, icon: "check", c: "var(--green)", sub: "entregas correctas" },
        { label: "Fallidos", value: st.fallidos || 0, icon: "alert", c: "var(--danger)", sub: "errores de envío" },
        { label: "En cola", valor: fmt(d.colas || 0), icon: "clock", c: "var(--warning)", sub: `${fmt(st.descartados || 0)} descartados` },
    ];
    pintar("discord-stats", miniStatsHtml(stats), $("#discord-stats"));
    const hist = d.historial || [];
    const html = hist.length ? hist.map((h) => `
        <div class="threat-item ${h.ok ? "" : "sev-alta"}">
            <div class="threat-top">
                <span class="tag ${h.ok ? "t-green" : "t-red"}">${icon(h.ok ? "check" : "alert")}${h.ok ? "Enviado" : "Error"}</span>
                <span class="threat-time">${esc(h.hora || "")}</span>
            </div>
            <div class="threat-title">${esc(h.titulo || "")}</div>
            <div class="threat-msg">${esc(h.detalle || "")}</div>
        </div>`).join("") : emptyHtml("send", "Sin envíos todavía");
    pintar("discord-historial", html, $("#discord-historial"));
}

async function refrescarDiscord(rellenar = false) {
    try {
        const data = await api("/api/discord");
        renderDiscord(data.discord, rellenar);
    } catch (e) { /* se reintenta en el siguiente ciclo */ }
}

/* ------------------------------------------------------------ NGFW resumen */
function renderNGFWResumen(n) {
    if (!n) return;
    const m = n.motor || {};
    const ec = n.estado_conexiones || {};
    const i = n.ips || {};
    const dd = n.ddos || {};
    const wf = n.webfilter || {};
    const dn = n.dnsproxy || {};
    const natD = n.nat || {};
    const fw = n.forward || {};
    const vp = n.vpn || {};
    const aud = n.auditoria || {};
    const stats = [
        { label: "Evaluaciones", value: m.evaluaciones || 0, icon: "activity", c: "var(--accent)", sub: `última: ${m.ultima || "—"}` },
        { label: "Permitidas", value: m.permitidas || 0, icon: "check", c: "var(--green)", sub: "flujos aceptados" },
        { label: "Bloqueadas", value: m.bloqueadas || 0, icon: "ban", c: "var(--danger)", sub: "flujos denegados" },
        { label: "Conexiones activas", value: ec.total || 0, icon: "globe", c: "var(--cyan)", sub: `máx. ${fmt(ec.maximo || 0)}` },
    ];
    pintar("ngfw-resumen-stats", miniStatsHtml(stats), $("#ngfw-resumen-stats"));

    const dnsActivo = !!(dn.activo && dn.config && dn.config.activo);
    const natSync = natD.sincronizacion || {};
    const ipsecEst = (vp.estado || {}).ipsec || {};
    const ovpnEst = (vp.estado || {}).openvpn || {};
    const wgEst = (vp.estado || {}).wireguard || {};
    const servicios = [
        { titulo: "Filtro de paquetes / zonas", sub: `${fmt((n.reglas || []).length)} reglas · política ${n.politica_defecto || "permitir"}`, icon: "filter", on: true, tag: "Operativo" },
        { titulo: "IPS / DPI", sub: `${fmt((i.firmas || []).length)} firmas · modo ${(i.config || {}).modo || "alertar"}`, icon: "shield", on: !!(i.config || {}).habilitado, tag: (i.config || {}).habilitado ? "Activo" : "Inactivo" },
        { titulo: "Mitigación DDoS", sub: `límite ${fmt((dd.config || {}).limite_conexiones || 0)} conexiones · ${fmt((dd.estadisticas || {}).bloqueos || 0)} bloqueos`, icon: "zap", on: !!(dd.config || {}).habilitado, tag: (dd.config || {}).habilitado ? "Activo" : "Inactivo" },
        { titulo: "Filtro web / DNS", sub: `${fmt((wf.estadisticas || {}).bloqueados || 0)} bloqueos web`, icon: "globe", on: !!(wf.config || {}).habilitado, tag: (wf.config || {}).habilitado ? "Activo" : "Inactivo" },
        { titulo: "Proxy DNS", sub: dn.error || (dn.config ? `${dn.config.host}:${dn.config.puerto} → ${dn.config.servidor}:${dn.config.puerto_servidor}` : "—"), icon: "server", on: dnsActivo, tag: dnsActivo ? "Escuchando" : (dn.error ? "Error" : "Detenido") },
        { titulo: "NAT en nftables", sub: natSync.motivo || "Sin sincronizar", icon: "refresh", on: !!natSync.activo, tag: natSync.activo ? "Aplicado" : "Degradado" },
        { titulo: "Reenviador de puertos", sub: `${fmt(fw.activas || 0)} activas de ${fmt(fw.total || 0)} · ${fmt(fw.conexiones || 0)} conexiones`, icon: "send", on: !!fw.corriendo, tag: fw.corriendo ? "Activo" : "Detenido" },
        { titulo: "WireGuard", sub: wgEst.motivo || "Sin aplicar", icon: "key", on: !!wgEst.aplicado, tag: wgEst.aplicado ? "Activo" : "Detenido" },
        { titulo: "OpenVPN", sub: ovpnEst.motivo || "Sin aplicar", icon: "lock", on: !!ovpnEst.aplicado, tag: ovpnEst.aplicado ? "Activo" : "Detenido" },
        { titulo: "IPsec", sub: ipsecEst.motivo || "Sin aplicar", icon: "lock", on: !!ipsecEst.aplicado, tag: ipsecEst.aplicado ? "Activo" : "Detenido" },
        { titulo: "Auditoría", sub: `${fmt(aud.total || 0)} registros · ${fmt(aud.bloqueados || 0)} bloqueos`, icon: "database", on: true, tag: "Registrando" },
    ];
    pintar("ngfw-servicios", infoListHtml(servicios), $("#ngfw-servicios"));

    const conns = ec.conexiones || [];
    let htmlConn;
    if (!conns.length) {
        htmlConn = emptyHtml("globe", "No hay conexiones registradas en la tabla de estado");
    } else {
        const filas = conns.map((c) => `
            <tr>
                <td><span class="tag t-cyan">${esc((c.protocolo || "").toUpperCase())}</span></td>
                <td class="col-ip">${esc(c.ip_origen || "—")}${c.puerto_origen ? ":" + esc(c.puerto_origen) : ""}</td>
                <td class="col-ip">${esc(c.ip_destino || "—")}${c.puerto_destino ? ":" + esc(c.puerto_destino) : ""}</td>
                <td><span class="badge sev-${c.estado === "established" ? "info" : (c.estado === "invalid" ? "alta" : "baja")}">${esc(c.estado || "new")}</span></td>
                <td>${esc(c.paquetes ?? 0)} pkts · ${fmtBytes(c.bytes || 0)}</td>
                <td class="col-time">${esc(c.edad ?? 0)}s</td>
            </tr>`).join("");
        htmlConn = `<table class="data-table">
            <thead><tr><th>Proto</th><th>Origen</th><th>Destino</th><th>Estado</th><th>Tráfico</th><th>Edad</th></tr></thead>
            <tbody>${filas}</tbody></table>`;
    }
    pintar("ngfw-conexiones", htmlConn, $("#ngfw-conexiones"));

    const audItems = (estado.auditoria.items || []).slice(0, 8);
    pintar("ngfw-resumen-auditoria",
        audItems.length ? audItems.map(auditoriaCard).join("") : emptyHtml("database", "Sin decisiones registradas todavía"),
        $("#ngfw-resumen-auditoria"));
}

/* ------------------------------------------------------------ NGFW reglas */
function renderNGFWReglas(n) {
    const reglas = n.reglas || [];
    if (document.activeElement !== $("#ngfw-politica-defecto")) {
        const sel = $("#ngfw-politica-defecto");
        if (sel) sel.value = n.politica_defecto || "permitir";
    }
    let html;
    if (!reglas.length) {
        html = emptyHtml("filter", "No hay reglas de filtrado configuradas");
    } else {
        const filas = reglas.map((r) => {
            const permitir = r.accion === "permitir";
            const origen = `${r.ip_origen || "any"}${r.puerto_origen && r.puerto_origen !== "any" ? ":" + r.puerto_origen : ""}`;
            const destino = `${r.ip_destino || "any"}${r.puerto_destino && r.puerto_destino !== "any" ? ":" + r.puerto_destino : ""}`;
            return `
            <tr>
                <td><strong>${esc(r.nombre)}</strong></td>
                <td><span class="tag ${permitir ? "t-green" : "t-red"}">${icon(permitir ? "check" : "ban")}${esc(r.accion)}</span></td>
                <td class="mono">${esc((r.protocolo || "any").toUpperCase())}</td>
                <td class="mono">${esc(origen)}</td>
                <td class="mono">${esc(destino)}</td>
                <td class="mono">${esc((r.zona_origen || "any") + " → " + (r.zona_destino || "any"))}</td>
                <td>${esc(r.coincidencias ?? 0)}</td>
                <td><span class="tag ${r.habilitada ? "t-cyan" : "t-muted"}">${r.habilitada ? "Activa" : "Pausada"}</span></td>
                <td>
                    <button class="btn btn-small btn-ghost" data-ngfw-regla-toggle="${esc(r.id)}" data-hab="${r.habilitada ? "1" : "0"}">${icon(r.habilitada ? "ban" : "play")}<span>${r.habilitada ? "Pausar" : "Activar"}</span></button>
                    <button class="btn btn-small btn-ghost" data-ngfw-regla-del="${esc(r.id)}">${icon("trash")}<span>Eliminar</span></button>
                </td>
            </tr>`;
        }).join("");
        html = `<table class="data-table">
            <thead><tr><th>Nombre</th><th>Acción</th><th>Proto</th><th>Origen</th><th>Destino</th><th>Zonas</th><th>Hits</th><th>Estado</th><th></th></tr></thead>
            <tbody>${filas}</tbody></table>`;
    }
    pintar("ngfw-reglas-lista", html, $("#ngfw-reglas-lista"));
}

/* ------------------------------------------------------------ NGFW zonas */
function renderNGFWZonas(n) {
    const z = n.zonas || {};
    const zonas = z.zonas || [];
    const politicas = z.politicas || {};
    const nombres = zonas.map((x) => x.nombre);
    const selO = $("#zona-pol-origen");
    const selD = $("#zona-pol-destino");
    if (selO && selD) {
        const firma = nombres.join("|");
        if (selO.dataset.firma !== firma) {
            const prevO = selO.value, prevD = selD.value;
            selO.innerHTML = nombres.map((x) => `<option value="${esc(x)}">${esc(x)}</option>`).join("");
            selD.innerHTML = nombres.map((x) => `<option value="${esc(x)}">${esc(x)}</option>`).join("");
            if (nombres.includes(prevO)) selO.value = prevO;
            if (nombres.includes(prevD)) selD.value = prevD;
            else if (nombres.includes("wan")) selD.value = "wan";
            selO.dataset.firma = firma;
        }
    }
    const filasZ = zonas.map((x) => `
        <tr>
            <td><strong>${esc(x.nombre)}</strong></td>
            <td>${esc(x.descripcion || "—")}</td>
            <td class="mono">${esc((x.cidrs || []).join(", "))}</td>
            <td>${x.vlan != null ? `<span class="tag t-violet">VLAN ${esc(x.vlan)}</span>` : "—"}</td>
            <td>${x.nombre === "wan" ? '<span class="tag t-muted">Fija</span>' : `<button class="btn btn-small btn-ghost" data-ngfw-zona-del="${esc(x.nombre)}">${icon("trash")}<span>Eliminar</span></button>`}</td>
        </tr>`).join("");
    pintar("ngfw-zonas-lista",
        zonas.length ? `<table class="data-table"><thead><tr><th>Zona</th><th>Descripción</th><th>CIDRs</th><th>VLAN</th><th></th></tr></thead><tbody>${filasZ}</tbody></table>` : emptyHtml("globe", "Sin zonas configuradas"),
        $("#ngfw-zonas-lista"));

    const claves = Object.keys(politicas).sort();
    const filasP = claves.map((k) => {
        const [o, d] = k.split("|");
        const permitir = politicas[k] === "permitir";
        return `
        <tr>
            <td class="mono">${esc(o)} → ${esc(d)}</td>
            <td><span class="tag ${permitir ? "t-green" : "t-red"}">${esc(politicas[k])}</span></td>
            <td><button class="btn btn-small btn-ghost" data-ngfw-pol-reset="${esc(o)}|${esc(d)}">${icon("refresh")}<span>Heredar</span></button></td>
        </tr>`;
    }).join("");
    pintar("ngfw-politicas-lista",
        claves.length ? `<table class="data-table"><thead><tr><th>Política explícita</th><th>Acción</th><th></th></tr></thead><tbody>${filasP}</tbody></table>` : emptyHtml("filter", "Sin políticas explícitas; se aplican las predeterminadas"),
        $("#ngfw-politicas-lista"));
}

/* ------------------------------------------------------------ NGFW apps */
function renderNGFWApps(n) {
    const apps = n.apps || {};
    const catalogo = apps.catalogo || {};
    const categorias = apps.categorias || {};
    const reglas = apps.reglas || [];
    const sel = $("#app-objetivo");
    if (sel) {
        const firma = JSON.stringify(catalogo) + JSON.stringify(categorias) + (sel.dataset.firma || "");
        const deseada = JSON.stringify(catalogo) + JSON.stringify(categorias);
        if ((sel.dataset.firma || "") !== deseada) {
            const prev = sel.value;
            const opts = [`<option value="*">Todas las aplicaciones (*)</option>`];
            Object.keys(categorias).forEach((c) => opts.push(`<option value="categoria:${esc(c)}">Categoría: ${esc(categorias[c])}</option>`));
            Object.keys(catalogo).forEach((id) => {
                const a = catalogo[id] || {};
                opts.push(`<option value="${esc(id)}">${esc(a.nombre || id)} (${esc(a.categoria || "app")})</option>`);
            });
            sel.innerHTML = opts.join("");
            if (prev && Array.from(sel.options).some((o) => o.value === prev)) sel.value = prev;
            sel.dataset.firma = deseada;
        }
    }
    let htmlReglas;
    if (!reglas.length) {
        htmlReglas = emptyHtml("filter", "Sin reglas de aplicaciones L7");
    } else {
        const filas = reglas.map((r) => `
            <tr>
                <td class="mono">${esc(r.objetivo)}</td>
                <td><span class="tag ${r.accion === "permitir" ? "t-green" : "t-red"}">${esc(r.accion)}</span></td>
                <td>${esc(r.coincidencias ?? 0)}</td>
                <td><button class="btn btn-small btn-ghost" data-ngfw-app-del="${esc(r.id)}">${icon("trash")}<span>Eliminar</span></button></td>
            </tr>`).join("");
        htmlReglas = `<table class="data-table"><thead><tr><th>Objetivo</th><th>Acción</th><th>Coincidencias</th><th></th></tr></thead><tbody>${filas}</tbody></table>`;
    }
    pintar("ngfw-apps-lista", htmlReglas, $("#ngfw-apps-lista"));

    const catHtml = Object.keys(catalogo).map((id) => {
        const a = catalogo[id] || {};
        return `<div class="threat-item">
            <div class="threat-top">
                <span class="tag t-violet">${icon("filter")}${esc(a.nombre || id)}</span>
                <span class="tag t-muted">${esc(a.categoria || "")}</span>
                <span class="threat-time mono">${esc(id)}</span>
            </div>
            <div class="threat-msg">${esc(a.descripcion || "")}</div>
        </div>`;
    }).join("");
    pintar("ngfw-apps-catalogo", catHtml || emptyHtml("filter", "Sin aplicaciones"), $("#ngfw-apps-catalogo"));

    const firmas = ((n.dpi || {}).firmas) || [];
    const firHtml = firmas.map((f) => `
        <div class="threat-item">
            <div class="threat-top">
                <span class="tag t-cyan">${icon("terminal")}${esc(f.nombre || f.id)}</span>
                <span class="badge sev-${esc(f.severidad || "info")}">${esc(sevLabel(f.severidad))}</span>
                <span class="threat-time mono">${esc(f.categoria || "")}</span>
            </div>
            <div class="threat-msg">${esc(f.descripcion || "")}</div>
        </div>`).join("");
    pintar("ngfw-dpi-firmas", firHtml || emptyHtml("terminal", "Sin firmas DPI"), $("#ngfw-dpi-firmas"));
}

/* ------------------------------------------------------------ NGFW IPS */
function renderNGFWIPS(n) {
    const d = n.ips || {};
    const st = d.estadisticas || {};
    const stats = [
        { label: "Detecciones", value: st.detecciones || 0, icon: "alert", c: "var(--warning)", sub: "payloads sospechosos" },
        { label: "Bloqueos IPS", value: st.bloqueos || 0, icon: "ban", c: "var(--danger)", sub: "modo bloquear" },
        { label: "Alertas", value: st.alertar || 0, icon: "zap", c: "var(--orange)", sub: "modo alertar" },
        { label: "Firmas activas", valor: `${fmt((d.firmas || []).filter((f) => f.habilitada).length)} / ${fmt((d.firmas || []).length)}`, icon: "filter", c: "var(--cyan)", sub: "catálogo IPS" },
    ];
    pintar("ngfw-ips-stats", miniStatsHtml(stats), $("#ngfw-ips-stats"));
    const ultimas = d.ultimas || [];
    const html = ultimas.length ? ultimas.map((u) => `
        <div class="threat-item sev-${esc(u.severidad || "info")}">
            <div class="threat-top">
                <span class="badge sev-${esc(u.severidad || "info")}">${esc(sevLabel(u.severidad))}</span>
                <span class="tag t-red">${icon("filter")}${esc(u.nombre || u.firma || "Firma")}</span>
                <span class="threat-time">${esc(u.hora || "")}</span>
            </div>
            <div class="threat-title">${icon("globe")}${esc(u.ip || "—")} <span class="mono" style="color:var(--muted)">→ ${esc(u.puerto ?? "—")}/tcp</span></div>
            <div class="threat-msg">${esc(u.categoria || "")} · ${u.bloqueado ? "Bloqueado" : "Permitido (alerta)"}${u.dominio ? " · " + esc(u.dominio) : ""}</div>
        </div>`).join("") : emptyHtml("filter", "Sin detecciones IPS todavía");
    pintar("ngfw-ips-ultimas", html, $("#ngfw-ips-ultimas"));
}

/* ------------------------------------------------------------ NGFW Web/DNS */
function renderNGFWWebDNS(n) {
    const wf = n.webfilter || {};
    const cfg = wf.config || {};
    const st = wf.estadisticas || {};
    const dns = n.dnsproxy || {};
    const dcfg = dns.config || {};
    const dst = dns.estadisticas || {};
    const chips = (lista, valores) => {
        const items = valores || [];
        if (!items.length) return '<span class="muted-text">Vacía</span>';
        return items.map((dom) => `<button type="button" class="domain-chip" data-web-del="${esc(dom)}" data-web-lista="${esc(lista)}" title="Eliminar">${esc(dom)} ×</button>`).join("");
    };
    pintar("web-dominios-bloqueados", chips("bloqueados", cfg.dominios_bloqueados), $("#web-dominios-bloqueados"));
    pintar("web-dominios-permitidos", chips("permitidos", cfg.dominios_permitidos), $("#web-dominios-permitidos"));
    const stats = [
        { label: "Consultas web", value: st.consultas || 0, icon: "globe", c: "var(--accent)", sub: `${fmt(st.permitidos || 0)} permitidas` },
        { label: "Bloqueos web", value: st.bloqueados || 0, icon: "ban", c: "var(--danger)", sub: "por categoría o lista" },
        { label: "Consultas DNS", value: dst.consultas || 0, icon: "server", c: "var(--cyan)", sub: `${fmt(dst.bloqueadas || 0)} bloqueadas` },
        { label: "DNS reenviadas", value: dst.reenviadas || 0, icon: "send", c: "var(--green)", sub: `${fmt(dst.errores || 0)} errores` },
    ];
    pintar("ngfw-web-stats", miniStatsHtml(stats), $("#ngfw-web-stats"));
    pintar("ngfw-dns-estado", infoListHtml([
        { titulo: "Proxy DNS", sub: dns.error || `Escucha ${dcfg.host || "127.0.0.1"}:${dcfg.puerto || 5353} → ${dcfg.servidor || "1.1.1.1"}:${dcfg.puerto_servidor || 53}`, icon: "server", on: !!dns.activo, tag: dns.activo ? "Escuchando" : (dns.error ? "Error" : "Detenido") },
        { titulo: "Reglas de filtrado web", sub: Object.values((wf.catalogo || {})).filter((c) => c.activa).map((c) => c.titulo).join(", ") || "Ninguna categoría activa", icon: "filter", on: !!cfg.habilitado, tag: cfg.habilitado ? "Activo" : "Inactivo" },
    ]), $("#ngfw-dns-estado"));
    const ultimas = dns.ultimas || [];
    const htmlUlt = ultimas.length ? ultimas.map((u) => `
        <div class="threat-item">
            <div class="threat-top">
                <span class="tag ${u.bloqueado ? "t-red" : "t-green"}">${icon(u.bloqueado ? "ban" : "check")}${u.bloqueado ? "Bloqueado" : "Permitido"}</span>
                <span class="tag t-muted">${esc(u.cliente || "")}</span>
                <span class="threat-time">${esc(u.hora || "")}</span>
            </div>
            <div class="threat-title mono">${esc(u.dominio || "—")}</div>
            <div class="threat-msg">${esc(u.categoria || "sin categoría")}</div>
        </div>`).join("") : emptyHtml("globe", "Sin consultas DNS todavía");
    pintar("ngfw-dns-ultimas", htmlUlt, $("#ngfw-dns-ultimas"));
}

/* ------------------------------------------------------------ NGFW NAT */
function renderNGFWNAT(n) {
    const natD = n.nat || {};
    const cfg = natD.config || {};
    const sync = natD.sincronizacion || {};
    const fw = n.forward || {};
    switchVisual("sw-nat-habilitado", cfg.habilitado);
    switchVisual("sw-nat-reenviador", cfg.reenviador);
    pintar("ngfw-nat-estado", infoListHtml([
        { titulo: "Sincronización nftables", sub: `${sync.motivo || "Sin sincronizar"} · ${fmt(sync.reglas || 0)} reglas${sync.ultima ? " · " + sync.ultima : ""}`, icon: "refresh", on: !!sync.activo, tag: sync.activo ? "Aplicado" : "Degradado" },
        { titulo: "Reenviador de puertos", sub: `${fmt(fw.activas || 0)} activas · ${fmt(fw.conexiones || 0)} conexiones · ${fmtBytes(fw.bytes_enviados || 0)} enviados / ${fmtBytes(fw.bytes_recibidos || 0)} recibidos`, icon: "send", on: !!fw.corriendo, tag: fw.corriendo ? "Activo" : "Detenido" },
    ]), $("#ngfw-nat-estado"));
    const snats = natD.snat || [];
    const filasS = snats.map((r) => `
        <tr>
            <td><strong>${esc(r.nombre || "—")}</strong></td>
            <td class="mono">${esc(r.cidr_origen || "—")}</td>
            <td><span class="tag t-cyan">${esc(r.tipo || "masquerade")}</span></td>
            <td class="mono">${esc(r.ip_salida || "—")}${r.interfaz ? " · " + esc(r.interfaz) : ""}</td>
            <td><button class="btn btn-small btn-ghost" data-ngfw-snat-del="${esc(r.id)}">${icon("trash")}<span>Eliminar</span></button></td>
        </tr>`).join("");
    pintar("ngfw-snat-lista",
        snats.length ? `<table class="data-table"><thead><tr><th>Nombre</th><th>CIDR origen</th><th>Tipo</th><th>Salida</th><th></th></tr></thead><tbody>${filasS}</tbody></table>` : emptyHtml("globe", "Sin reglas SNAT"),
        $("#ngfw-snat-lista"));
    const pfs = natD.port_forwards || [];
    const filasP = pfs.map((r) => `
        <tr>
            <td><strong>${esc(r.nombre || "—")}</strong></td>
            <td class="mono">${esc((r.protocolo || "tcp").toUpperCase())}</td>
            <td class="mono">${esc(r.ip_externa || "0.0.0.0")}:${esc(r.puerto_externo)}</td>
            <td class="mono">${esc(r.ip_interna)}:${esc(r.puerto_interno)}</td>
            <td><button class="btn btn-small btn-ghost" data-ngfw-pf-del="${esc(r.id)}">${icon("trash")}<span>Eliminar</span></button></td>
        </tr>`).join("");
    pintar("ngfw-pf-lista",
        pfs.length ? `<table class="data-table"><thead><tr><th>Nombre</th><th>Proto</th><th>Externo</th><th>Interno</th><th></th></tr></thead><tbody>${filasP}</tbody></table>` : emptyHtml("send", "Sin redirecciones de puerto"),
        $("#ngfw-pf-lista"));
}

/* ------------------------------------------------------------ NGFW VPN */
function renderNGFWVPN(n) {
    const vp = n.vpn || {};
    const cfg = vp.config || {};
    const wg = cfg.wireguard || {};
    const est = vp.estado || {};
    const marcar = (id, st) => {
        const el = document.getElementById(id);
        if (!el) return;
        const ok = !!(st && st.aplicado);
        el.className = `tag ${ok ? "t-green" : "t-muted"}`;
        el.textContent = ok ? "Activo" : ((st && st.motivo) || "Detenido");
        el.title = (st && st.motivo) || "";
    };
    marcar("vpn-wg-estado", est.wireguard);
    marcar("vpn-ovpn-estado", est.openvpn);
    marcar("vpn-ipsec-estado", est.ipsec);
    if (document.activeElement !== $("#wg-clave-privada")) {
        const inp = $("#wg-clave-privada");
        if (inp) {
            inp.value = "";
            inp.placeholder = wg.clave_privada_configurada ? "•••••••• (se mantiene la actual)" : "Pega o genera una clave privada";
        }
    }
    const peers = wg.peers || [];
    const filasP = peers.map((p) => `
        <tr>
            <td><strong>${esc(p.nombre || "peer")}</strong></td>
            <td class="mono">${esc(p.clave_publica || "")}</td>
            <td class="mono">${esc(p.ip_permitida || "")}</td>
            <td class="mono">${esc(p.preshared_key || "—")}</td>
            <td><button class="btn btn-small btn-ghost" data-vpn-peer-del="${esc(p.id)}">${icon("trash")}<span>Eliminar</span></button></td>
        </tr>`).join("");
    pintar("ngfw-wg-peers",
        peers.length ? `<table class="data-table"><thead><tr><th>Nombre</th><th>Clave pública</th><th>IP permitida</th><th>PSK</th><th></th></tr></thead><tbody>${filasP}</tbody></table>` : emptyHtml("key", "Sin peers configurados"),
        $("#ngfw-wg-peers"));
    const rt = vp.wireguard_runtime || {};
    const rtPeers = rt.peers || [];
    const items = [
        { titulo: "Estado WireGuard", sub: rt.motivo || "—", icon: "key", on: !!rt.activo, tag: rt.activo ? "Activo" : "Inactivo" },
        { titulo: "Herramientas del sistema", sub: Object.entries(vp.herramientas || {}).map(([k, v]) => `${k}: ${v ? "sí" : "no"}`).join(" · "), icon: "server", on: true, tag: "Detectadas" },
    ];
    rtPeers.forEach((p) => items.push({ titulo: p.endpoint || "Peer WireGuard", sub: `Handshake: ${p.ultimo_handshake || "—"} · RX ${fmtBytes(p.recibido || 0)} · TX ${fmtBytes(p.enviado || 0)}`, icon: "activity", on: true, tag: "Peer" }));
    pintar("ngfw-wg-runtime", infoListHtml(items), $("#ngfw-wg-runtime"));
    const configs = vp.configs || {};
    const bloque = (titulo, texto) => `
        <div class="vpn-config">
            <div class="card-head"><div><h3>${esc(titulo)}</h3></div></div>
            <pre class="code-block">${esc(texto || "—")}</pre>
        </div>`;
    pintar("ngfw-vpn-configs",
        bloque("WireGuard", configs.wireguard) + bloque("OpenVPN", configs.openvpn) + bloque("IPsec", configs.ipsec),
        $("#ngfw-vpn-configs"));
}

/* ------------------------------------------------------------ NGFW formularios */
function rellenarFormulariosNGFW(n) {
    const nIps = n.ips || {};
    const ipsCfg = nIps.config || {};
    const ipsCats = nIps.categorias || {};
    const ipsFirmas = nIps.firmas || [];
    switchVisual("sw-ips-habilitado", ipsCfg.habilitado);
    setSelectVal("ips-modo", ipsCfg.modo || "alertar");
    setSelectVal("ips-severidad", ipsCfg.severidad_minima || "alta");
    setVal("ips-duracion", ipsCfg.duracion_bloqueo ?? 1800);
    const activasIps = ipsCfg.categorias || {};
    pintar("ips-categorias", Object.keys(ipsCats).map((c) => `
        <label class="check-item"><input type="checkbox" name="ips-cat" value="${esc(c)}" ${activasIps[c] ? "checked" : ""}><span>${esc(ipsCats[c])}</span></label>`).join(""), $("#ips-categorias"));
    const filasFirmas = ipsFirmas.map((f) => `
        <tr>
            <td><label class="check-item"><input type="checkbox" data-ips-firma="${esc(f.id)}" ${f.habilitada ? "checked" : ""}><span class="mono">${esc(f.id)}</span></label></td>
            <td>${esc(f.nombre || "")}</td>
            <td><span class="tag t-muted">${esc(f.categoria || "")}</span></td>
            <td><span class="badge sev-${esc(f.severidad || "info")}">${esc(sevLabel(f.severidad))}</span></td>
            <td>${esc(f.descripcion || "")}</td>
        </tr>`).join("");
    pintar("ngfw-ips-firmas",
        ipsFirmas.length ? `<table class="data-table"><thead><tr><th>Activa</th><th>Firma</th><th>Categoría</th><th>Severidad</th><th>Descripción</th></tr></thead><tbody>${filasFirmas}</tbody></table>` : emptyHtml("filter", "Sin firmas IPS"),
        $("#ngfw-ips-firmas"));

    const wf = n.webfilter || {};
    const wfCfg = wf.config || {};
    const wfCat = wf.catalogo || {};
    switchVisual("sw-webfilter-habilitado", wfCfg.habilitado);
    pintar("web-categorias", Object.keys(wfCat).map((c) => {
        const info = wfCat[c] || {};
        return `<label class="check-item" title="${esc(info.descripcion || "")}"><input type="checkbox" name="web-cat" value="${esc(c)}" ${info.activa ? "checked" : ""}><span>${esc(info.titulo || c)}</span></label>`;
    }).join(""), $("#web-categorias"));

    const dns = n.dnsproxy || {};
    const dcfg = dns.config || {};
    switchVisual("sw-dnsproxy-activo", dcfg.activo);
    setVal("dns-host", dcfg.host || "127.0.0.1");
    setVal("dns-puerto", dcfg.puerto ?? 5353);
    setVal("dns-servidor", dcfg.servidor || "1.1.1.1");
    setVal("dns-puerto-servidor", dcfg.puerto_servidor ?? 53);

    renderNGFWNAT(n);

    const vp = n.vpn || {};
    const vcfg = vp.config || {};
    const wg = vcfg.wireguard || {};
    const ov = vcfg.openvpn || {};
    const ip = vcfg.ipsec || {};
    setVal("wg-interfaz", wg.interfaz || "wg-nocturnet");
    setVal("wg-puerto", wg.puerto ?? 51820);
    setVal("wg-direccion", wg.direccion || "10.66.66.1/24");
    setVal("wg-endpoint", wg.endpoint || "");
    setVal("wg-dns", wg.dns || "1.1.1.1");
    setVal("wg-mtu", wg.mtu ?? 1420);
    setVal("wg-clave-publica", wg.clave_publica || "");
    setVal("ovpn-puerto", ov.puerto ?? 1194);
    setSelectVal("ovpn-protocolo", ov.protocolo || "udp");
    setVal("ovpn-subred", ov.subred || "10.8.0.0/24");
    setSelectVal("ovpn-cifrado", ov.cifrado || "AES-256-GCM");
    setVal("ovpn-ca", ov.ca || "");
    setVal("ovpn-cert", ov.certificado || "");
    setVal("ovpn-key", ov.clave_certificado || "");
    setVal("ovpn-dh", ov.dh || "");
    setVal("ovpn-extra", ov.extra || "");
    setVal("ipsec-gateway", ip.gateway || "");
    setVal("ipsec-local", ip.subred_local || "192.168.0.0/16");
    setVal("ipsec-remota", ip.subred_remota || "10.0.0.0/8");
    setVal("ipsec-propuesta", ip.propuesta || "aes256-sha256-modp2048");
    setVal("ipsec-interfaz", ip.interfaz || "wan");
    const psk = $("#ipsec-psk");
    if (psk && document.activeElement !== psk) {
        psk.value = "";
        psk.placeholder = ip.psk_configurada ? "•••••••• (se mantiene la actual)" : "Clave precompartida";
    }
    estado.ngfwForms = true;
}

/* ------------------------------------------------------------ NGFW auditoría */
function renderNGFWAuditoriaStats(n) {
    if (!n) return;
    const a = n.auditoria || {};
    const stats = [
        { label: "Registros", value: a.total || 0, icon: "database", c: "var(--accent)", sub: `máx. ${fmt(a.maximo || 0)}` },
        { label: "Permitidos", value: a.permitidos || 0, icon: "check", c: "var(--green)", sub: "tráfico aceptado" },
        { label: "Bloqueados", value: a.bloqueados || 0, icon: "ban", c: "var(--danger)", sub: "tráfico denegado" },
        { label: "Etapas", value: Object.keys(a.por_etapa || {}).length, icon: "filter", c: "var(--cyan)", sub: "módulos con decisiones" },
    ];
    pintar("ngfw-auditoria-stats", miniStatsHtml(stats), $("#ngfw-auditoria-stats"));
}

function renderNGFWAuditoria() {
    const a = estado.auditoria;
    const items = a.items || [];
    let html;
    if (!items.length) {
        html = emptyHtml("database", "Sin registros de auditoría para estos filtros");
    } else {
        const filas = items.map((r) => {
            const ok = r.accion === "permitir";
            return `
            <tr>
                <td class="col-time">${esc(r.hora || "")}</td>
                <td><span class="tag ${ok ? "t-green" : "t-red"}">${esc(r.accion || "")}</span></td>
                <td><span class="tag t-muted">${esc(r.etapa || "")}</span></td>
                <td class="col-ip">${esc(r.ip_origen || "—")}${r.puerto_origen ? ":" + esc(r.puerto_origen) : ""}</td>
                <td class="col-ip">${esc(r.ip_destino || "—")}${r.puerto_destino ? ":" + esc(r.puerto_destino) : ""}</td>
                <td class="mono">${esc((r.zona_origen || "—") + " → " + (r.zona_destino || "—"))}</td>
                <td class="mono">${esc(r.aplicacion || "—")}${r.dominio ? " · " + esc(r.dominio) : ""}</td>
                <td class="col-msg">${esc(r.motivo || "—")}${r.regla ? " (" + esc(r.regla) + ")" : ""}</td>
            </tr>`;
        }).join("");
        html = `<table class="data-table">
            <thead><tr><th>Hora</th><th>Acción</th><th>Etapa</th><th>Origen</th><th>Destino</th><th>Zonas</th><th>App/Dominio</th><th>Motivo</th></tr></thead>
            <tbody>${filas}</tbody></table>`;
    }
    pintar("ngfw-auditoria-" + a.rev, html, $("#ngfw-auditoria-lista"));
    const foot = $("#footer-auditoria");
    if (foot) {
        const mas = a.items.length < a.total
            ? `<button class="btn btn-small btn-ghost" type="button" data-aud-mas="1">${icon("refresh")}<span>Cargar más</span></button>`
            : "";
        const htmlFoot = `<span class="list-count">Mostrando ${fmt(a.items.length)} de ${fmt(a.total)}</span>${mas}`;
        pintar("aud-footer-" + a.rev, htmlFoot, foot);
    }
    const exp = $("#btn-auditoria-export");
    if (exp) {
        const p = new URLSearchParams();
        if (a.filtros.accion) p.set("accion", a.filtros.accion);
        if (a.filtros.etapa) p.set("etapa", a.filtros.etapa);
        if (a.filtros.q) p.set("q", a.filtros.q);
        const qs = p.toString();
        exp.href = "/api/auditoria/export" + (qs ? "?" + qs : "");
    }
}

async function cargarAuditoria(acumular = false) {
    const a = estado.auditoria;
    if (a.cargando) return;
    a.cargando = true;
    if (acumular) a.mostrar += 100;
    else a.mostrar = Math.max(a.mostrar, 100);
    try {
        const p = new URLSearchParams();
        if (a.filtros.accion) p.set("accion", a.filtros.accion);
        if (a.filtros.etapa) p.set("etapa", a.filtros.etapa);
        if (a.filtros.q) p.set("q", a.filtros.q);
        p.set("limite", String(a.mostrar));
        const data = await api("/api/auditoria?" + p.toString());
        a.items = data.auditoria || [];
        a.total = Number(data.total || 0);
        a.rev += 1;
        renderNGFWAuditoria();
        if (estado.ngfw) renderNGFWResumen(estado.ngfw);
    } catch (e) {
        toast(e.message || "No se pudo cargar la auditoría", "error");
    } finally {
        a.cargando = false;
    }
}

function renderNGFW(forceForms = false) {
    const n = estado.ngfw;
    if (!n) return;
    renderNGFWResumen(n);
    renderNGFWReglas(n);
    renderNGFWZonas(n);
    renderNGFWApps(n);
    renderNGFWIPS(n);
    renderNGFWWebDNS(n);
    renderNGFWVPN(n);
    renderNGFWAuditoriaStats(n);
    if (forceForms || !estado.ngfwForms) rellenarFormulariosNGFW(n);
    renderNGFWAuditoria();
}

async function refrescarNGFW(forceForms = false) {
    if (estado.ngfwCargando) return;
    estado.ngfwCargando = true;
    try {
        const data = await api("/api/ngfw");
        estado.ngfw = data.ngfw;
        renderNGFW(forceForms);
    } catch (e) {
        // Sin mensajes de estado: se reintenta en el siguiente ciclo.
    } finally {
        estado.ngfwCargando = false;
    }
}

function abrirTabNGFW(tab) {
    if (!tab) return;
    estado.ngfwTab = tab;
    $$("#ngfw-tabs button").forEach((b) => b.classList.toggle("active", b.dataset.ngfwTab === tab));
    $$(".ngfw-panel").forEach((p) => p.classList.toggle("active", p.id === "ngfw-tab-" + tab));
    if (tab === "auditoria") cargarAuditoria(false);
    if (tab === "simulador") {
        const el = $("#sim-payload");
        if (el && !el.value) el.value = "GET / HTTP/1.1\nHost: ejemplo.test\n\n";
    }
}

/* ------------------------------------------------------------ acciones NGFW/Discord */
async function accionNGFW(clave, fn) {
    return accion("ngfw-" + clave, async () => {
        const res = await fn();
        if (res && res.aviso) toast(res.aviso, "info");
    });
}

function valorNumero(id) {
    const v = valor(id);
    if (v === "") return null;
    const n = Number(v);
    return Number.isFinite(n) ? n : v;
}

function enlazarEventosDiscord() {
    const vista = $("#view-discord");
    if (!vista) return;
    $("#sw-discord-activo").addEventListener("click", () => toggleSwitch("sw-discord-activo"));

    $("#form-discord").addEventListener("submit", (ev) => {
        ev.preventDefault();
        const body = {
            activo: switchLeer("sw-discord-activo"),
            severidad_minima: valor("discord-severidad"),
            nombre: valor("discord-nombre") || "Nocturnet",
        };
        const webhook = valor("discord-webhook");
        if (webhook) body.webhook = webhook;
        accion("discord-guardar", async () => {
            const res = await post("/api/discord", body);
            renderDiscord(res.discord, true);
            toast("Configuración de Discord guardada");
            await refrescarDiscord(true);
        });
    });

    $("#btn-discord-probar").addEventListener("click", () => {
        const boton = $("#btn-discord-probar");
        accion("discord-probar", async () => {
            boton.disabled = true;
            try {
                const body = { mensaje: valor("discord-mensaje") || undefined };
                const webhook = valor("discord-webhook");
                if (webhook) body.webhook = webhook;
                await post("/api/discord/probar", body);
                toast("Mensaje de prueba enviado a Discord");
                await refrescarDiscord(false);
            } finally {
                boton.disabled = false;
            }
        });
    });
}

function enlazarEventosNGFW() {
    const vista = $("#view-ngfw");
    if (!vista) return;

    $("#ngfw-tabs").addEventListener("click", (ev) => {
        const btn = ev.target.closest("button[data-ngfw-tab]");
        if (btn) abrirTabNGFW(btn.dataset.ngfwTab);
    });

    const switches = {
        "sw-ips-habilitado": "sw-ips-habilitado",
        "sw-webfilter-habilitado": "sw-webfilter-habilitado",
        "sw-dnsproxy-activo": "sw-dnsproxy-activo",
        "sw-nat-habilitado": "sw-nat-habilitado",
        "sw-nat-reenviador": "sw-nat-reenviador",
    };
    Object.keys(switches).forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.addEventListener("click", () => toggleSwitch(id));
    });

    vista.addEventListener("click", (ev) => {
        const t = ev.target;
        const reglaToggle = t.closest("[data-ngfw-regla-toggle]");
        if (reglaToggle) {
            const id = Number(reglaToggle.dataset.ngfwReglaToggle);
            const habilitada = reglaToggle.dataset.hab !== "1";
            accionNGFW("regla-toggle", async () => {
                await post("/api/ngfw/reglas/actualizar", { id, habilitada });
                toast(habilitada ? "Regla activada" : "Regla pausada");
                await refrescarNGFW(false);
            });
            return;
        }
        const reglaDel = t.closest("[data-ngfw-regla-del]");
        if (reglaDel) {
            if (!confirm("¿Eliminar esta regla de filtrado?")) return;
            accionNGFW("regla-del", async () => {
                await post("/api/ngfw/reglas/eliminar", { id: Number(reglaDel.dataset.ngfwReglaDel) });
                toast("Regla eliminada");
                await refrescarNGFW(false);
            });
            return;
        }
        const zonaDel = t.closest("[data-ngfw-zona-del]");
        if (zonaDel) {
            if (!confirm(`¿Eliminar la zona ${zonaDel.dataset.ngfwZonaDel}?`)) return;
            accionNGFW("zona-del", async () => {
                await post("/api/ngfw/zonas/eliminar", { nombre: zonaDel.dataset.ngfwZonaDel });
                toast("Zona eliminada");
                await refrescarNGFW(false);
            });
            return;
        }
        const polReset = t.closest("[data-ngfw-pol-reset]");
        if (polReset) {
            const [origen, destino] = polReset.dataset.ngfwPolReset.split("|");
            accionNGFW("pol-reset", async () => {
                await post("/api/ngfw/zonas/politica", { origen, destino, accion: "heredar" });
                toast("Política restablecida");
                await refrescarNGFW(false);
            });
            return;
        }
        const appDel = t.closest("[data-ngfw-app-del]");
        if (appDel) {
            if (!confirm("¿Eliminar esta regla de aplicación?")) return;
            accionNGFW("app-del", async () => {
                await post("/api/ngfw/apps/eliminar", { id: Number(appDel.dataset.ngfwAppDel) });
                toast("Regla de aplicación eliminada");
                await refrescarNGFW(false);
            });
            return;
        }
        const webDel = t.closest("[data-web-del]");
        if (webDel) {
            accionNGFW("web-del", async () => {
                await post("/api/ngfw/webfilter/dominio", {
                    dominio: webDel.dataset.webDel,
                    lista: webDel.dataset.webLista,
                    accion: "eliminar",
                });
                toast("Dominio eliminado");
                await refrescarNGFW(true);
            });
            return;
        }
        const snatDel = t.closest("[data-ngfw-snat-del]");
        if (snatDel) {
            accionNGFW("snat-del", async () => {
                await post("/api/ngfw/nat/snat/eliminar", { id: Number(snatDel.dataset.ngfwSnatDel) });
                toast("Regla SNAT eliminada");
                await refrescarNGFW(false);
            });
            return;
        }
        const pfDel = t.closest("[data-ngfw-pf-del]");
        if (pfDel) {
            accionNGFW("pf-del", async () => {
                await post("/api/ngfw/nat/portforward/eliminar", { id: Number(pfDel.dataset.ngfwPfDel) });
                toast("Redirección eliminada");
                await refrescarNGFW(false);
            });
            return;
        }
        const vpnPeerDel = t.closest("[data-vpn-peer-del]");
        if (vpnPeerDel) {
            accionNGFW("peer-del", async () => {
                await post("/api/ngfw/vpn/peer/eliminar", { id: Number(vpnPeerDel.dataset.vpnPeerDel) });
                toast("Peer eliminado");
                await refrescarNGFW(true);
            });
            return;
        }
        if (t.closest("[data-aud-mas]")) {
            cargarAuditoria(true);
            return;
        }
        if (t.closest("#btn-estado-limpiar")) {
            accionNGFW("estado-limpiar", async () => {
                await post("/api/ngfw/estado/limpiar", {});
                toast("Tabla de conexiones vaciada");
                await refrescarNGFW(false);
            });
            return;
        }
        if (t.closest("#btn-ips-reset")) {
            accionNGFW("ips-reset", async () => {
                await post("/api/ngfw/ips/reset", {});
                toast("Estadísticas IPS reiniciadas");
                await refrescarNGFW(false);
            });
            return;
        }
        if (t.closest("#btn-usuario-ngfw")) return;
        if (t.closest("#btn-nat-sync")) {
            accionNGFW("nat-sync", async () => {
                const res = await post("/api/ngfw/nat/sincronizar", {});
                toast((res.sincronizacion && res.sincronizacion.motivo) || "NAT sincronizado");
                await refrescarNGFW(false);
            });
            return;
        }
        if (t.closest("#btn-nat-limpiar")) {
            accionNGFW("nat-limpiar", async () => {
                const res = await post("/api/ngfw/nat/limpiar", {});
                toast((res.sincronizacion && res.sincronizacion.motivo) || "Reglas retiradas");
                await refrescarNGFW(false);
            });
            return;
        }
        const fwAccion = [
            ["#btn-forward-iniciar", "/api/ngfw/forward/iniciar", "Reenviador iniciado"],
            ["#btn-forward-detener", "/api/ngfw/forward/detener", "Reenviador detenido"],
            ["#btn-forward-reiniciar", "/api/ngfw/forward/reiniciar", "Reenviador reiniciado"],
        ].find(([sel]) => t.closest(sel));
        if (fwAccion) {
            accionNGFW("forward-" + fwAccion[1], async () => {
                await post(fwAccion[1], {});
                toast(fwAccion[2]);
                await refrescarNGFW(false);
            });
            return;
        }
        if (t.closest("#btn-wg-generar")) {
            accionNGFW("wg-generar", async () => {
                const res = await post("/api/ngfw/vpn/claves", {});
                const claves = res.claves || {};
                setVal("wg-clave-privada", claves.clave_privada || "");
                setVal("wg-clave-publica", claves.clave_publica || "");
                toast("Claves WireGuard generadas; pulsa Guardar WireGuard");
            });
            return;
        }
        const vpnAccion = [
            ["#btn-wg-aplicar", "/api/ngfw/vpn/aplicar", "wireguard", "WireGuard"],
            ["#btn-wg-detener", "/api/ngfw/vpn/detener", "wireguard", "WireGuard"],
            ["#btn-ovpn-aplicar", "/api/ngfw/vpn/aplicar", "openvpn", "OpenVPN"],
            ["#btn-ovpn-detener", "/api/ngfw/vpn/detener", "openvpn", "OpenVPN"],
            ["#btn-ipsec-aplicar", "/api/ngfw/vpn/aplicar", "ipsec", "IPsec"],
            ["#btn-ipsec-detener", "/api/ngfw/vpn/detener", "ipsec", "IPsec"],
        ].find(([sel]) => t.closest(sel));
        if (vpnAccion) {
            const [sel, ruta, seccion, nombre] = vpnAccion;
            accionNGFW("vpn-" + sel, async () => {
                const res = await post(ruta, { seccion });
                const st = ((res.vpn || {}).estado || {})[seccion] || {};
                toast(`${nombre}: ${st.motivo || (st.aplicado ? "aplicado" : "detenido")}`);
                await refrescarNGFW(false);
            });
            return;
        }
        if (t.closest("#btn-auditoria-limpiar")) {
            if (!confirm("¿Eliminar todos los registros de auditoría?")) return;
            accionNGFW("aud-limpiar", async () => {
                await post("/api/ngfw/auditoria/limpiar", {});
                estado.auditoria.items = [];
                estado.auditoria.total = 0;
                toast("Auditoría limpiada");
                await refrescarNGFW(false);
                await cargarAuditoria(false);
            });
            return;
        }
    });

    $("#form-ngfw-politica-defecto").addEventListener("submit", (ev) => {
        ev.preventDefault();
        accionNGFW("politica-defecto", async () => {
            await post("/api/ngfw/politica_defecto", { accion: valor("ngfw-politica-defecto") });
            toast("Política por defecto guardada");
            await refrescarNGFW(false);
        });
    });

    $("#form-ngfw-regla").addEventListener("submit", (ev) => {
        ev.preventDefault();
        const body = {
            nombre: valor("regla-nombre"),
            accion: valor("regla-accion"),
            protocolo: valor("regla-protocolo"),
            ip_origen: valor("regla-ip-origen") || "any",
            puerto_origen: valor("regla-puerto-origen") || "any",
            ip_destino: valor("regla-ip-destino") || "any",
            puerto_destino: valor("regla-puerto-destino") || "any",
            zona_origen: valor("regla-zona-origen") || "any",
            zona_destino: valor("regla-zona-destino") || "any",
            habilitada: true,
        };
        if (!body.nombre) {
            toast("Introduce un nombre para la regla", "error");
            return;
        }
        accionNGFW("regla-add", async () => {
            await post("/api/ngfw/reglas", body);
            $("#form-ngfw-regla").reset();
            toast("Regla añadida");
            await refrescarNGFW(false);
        });
    });

    $("#form-ngfw-zona").addEventListener("submit", (ev) => {
        ev.preventDefault();
        accionNGFW("zona-add", async () => {
            await post("/api/ngfw/zonas", {
                nombre: valor("zona-nombre"),
                descripcion: valor("zona-descripcion"),
                cidrs: valor("zona-cidrs"),
                vlan: valorNumero("zona-vlan"),
            });
            $("#form-ngfw-zona").reset();
            toast("Zona añadida");
            await refrescarNGFW(false);
        });
    });

    $("#form-ngfw-politica-zona").addEventListener("submit", (ev) => {
        ev.preventDefault();
        accionNGFW("pol-zona", async () => {
            await post("/api/ngfw/zonas/politica", {
                origen: valor("zona-pol-origen"),
                destino: valor("zona-pol-destino"),
                accion: valor("zona-pol-accion"),
            });
            toast("Política de zonas actualizada");
            await refrescarNGFW(false);
        });
    });

    $("#form-ngfw-app").addEventListener("submit", (ev) => {
        ev.preventDefault();
        accionNGFW("app-add", async () => {
            await post("/api/ngfw/apps", {
                objetivo: valor("app-objetivo"),
                accion: valor("app-accion"),
            });
            toast("Regla de aplicación añadida");
            await refrescarNGFW(false);
        });
    });

    $("#form-ngfw-ips").addEventListener("submit", (ev) => {
        ev.preventDefault();
        const categorias = {};
        $$("input[name='ips-cat']").forEach((c) => { categorias[c.value] = c.checked; });
        const deshabilitadas = $$("input[data-ips-firma]").filter((c) => !c.checked).map((c) => c.dataset.ipsFirma);
        accionNGFW("ips-config", async () => {
            await post("/api/ngfw/ips/config", {
                habilitado: switchLeer("sw-ips-habilitado"),
                modo: valor("ips-modo"),
                severidad_minima: valor("ips-severidad"),
                duracion_bloqueo: valorNumero("ips-duracion"),
                categorias,
                firmas_deshabilitadas: deshabilitadas,
            });
            toast("Configuración IPS guardada");
            await refrescarNGFW(true);
        });
    });

    $("#form-ngfw-webfilter").addEventListener("submit", (ev) => {
        ev.preventDefault();
        const categorias = {};
        $$("input[name='web-cat']").forEach((c) => { categorias[c.value] = c.checked; });
        accionNGFW("wf-config", async () => {
            await post("/api/ngfw/webfilter/config", {
                habilitado: switchLeer("sw-webfilter-habilitado"),
                categorias,
            });
            toast("Filtro web guardado");
            await refrescarNGFW(true);
        });
    });

    $("#form-ngfw-webfilter-dominio").addEventListener("submit", (ev) => {
        ev.preventDefault();
        const dominio = valor("web-dominio");
        if (!dominio) {
            toast("Introduce un dominio", "error");
            return;
        }
        accionNGFW("wf-dominio", async () => {
            await post("/api/ngfw/webfilter/dominio", {
                lista: valor("web-lista"),
                accion: valor("web-accion"),
                dominio,
            });
            setVal("web-dominio", "");
            toast("Lista de dominios actualizada");
            await refrescarNGFW(true);
        });
    });

    $("#form-ngfw-webfilter-evaluar").addEventListener("submit", (ev) => {
        ev.preventDefault();
        accionNGFW("wf-eval", async () => {
            const res = await post("/api/ngfw/webfilter/evaluar", { dominio: valor("web-evaluar") });
            const r = res.resultado || {};
            $("#web-evaluar-resultado").innerHTML = `
                <div class="result-line">
                    <span class="tag ${r.bloqueado ? "t-red" : "t-green"}">${icon(r.bloqueado ? "ban" : "check")}${r.bloqueado ? "Bloqueado" : "Permitido"}</span>
                    <strong class="mono">${esc(r.dominio || "")}</strong>
                    <span>${esc(r.motivo || "")}</span>
                </div>`;
        });
    });

    $("#form-ngfw-dnsproxy").addEventListener("submit", (ev) => {
        ev.preventDefault();
        accionNGFW("dns-config", async () => {
            await post("/api/ngfw/dnsproxy", {
                activo: switchLeer("sw-dnsproxy-activo"),
                host: valor("dns-host") || "127.0.0.1",
                puerto: valorNumero("dns-puerto"),
                servidor: valor("dns-servidor") || "1.1.1.1",
                puerto_servidor: valorNumero("dns-puerto-servidor"),
            });
            toast("Proxy DNS actualizado");
            await refrescarNGFW(true);
        });
    });

    const toggleNat = (campo) => {
        accionNGFW("nat-global-" + campo, async () => {
            const body = {};
            body.habilitado = switchLeer("sw-nat-habilitado");
            body.reenviador = switchLeer("sw-nat-reenviador");
            const res = await post("/api/ngfw/nat/global", body);
            const nat = res.nat || {};
            const sync = nat.sincronizacion || {};
            toast(sync.motivo || "Configuración NAT actualizada");
            await refrescarNGFW(false);
        });
    };
    $("#sw-nat-habilitado").addEventListener("click", () => {
        // El cambio visual ya lo hizo el listener genérico; persiste el estado.
        setTimeout(() => toggleNat("habilitado"), 0);
    });
    $("#sw-nat-reenviador").addEventListener("click", () => {
        setTimeout(() => toggleNat("reenviador"), 0);
    });

    $("#form-ngfw-snat").addEventListener("submit", (ev) => {
        ev.preventDefault();
        const body = {
            nombre: valor("snat-nombre"),
            cidr_origen: valor("snat-cidr"),
            tipo: valor("snat-tipo"),
            interfaz: valor("snat-interfaz"),
        };
        if (body.tipo === "snat") body.ip_salida = valor("snat-ip");
        accionNGFW("snat-add", async () => {
            await post("/api/ngfw/nat/snat", body);
            $("#form-ngfw-snat").reset();
            toast("Regla SNAT añadida");
            await refrescarNGFW(false);
        });
    });

    $("#form-ngfw-portforward").addEventListener("submit", (ev) => {
        ev.preventDefault();
        const body = {
            nombre: valor("pf-nombre"),
            protocolo: valor("pf-protocolo"),
            ip_externa: valor("pf-ip-externa") || "0.0.0.0",
            puerto_externo: valorNumero("pf-puerto-externo"),
            ip_interna: valor("pf-ip-interna"),
            puerto_interno: valorNumero("pf-puerto-interno"),
        };
        accionNGFW("pf-add", async () => {
            await post("/api/ngfw/nat/portforward", body);
            $("#form-ngfw-portforward").reset();
            setVal("pf-ip-externa", "0.0.0.0");
            toast("Redirección de puerto añadida");
            await refrescarNGFW(false);
        });
    });

    $("#form-vpn-wireguard").addEventListener("submit", (ev) => {
        ev.preventDefault();
        const datos = {
            interfaz: valor("wg-interfaz"),
            puerto: valorNumero("wg-puerto"),
            direccion: valor("wg-direccion"),
            endpoint: valor("wg-endpoint"),
            dns: valor("wg-dns"),
            mtu: valorNumero("wg-mtu"),
            clave_publica: valor("wg-clave-publica"),
        };
        const priv = valor("wg-clave-privada");
        if (priv) datos.clave_privada = priv;
        accionNGFW("wg-config", async () => {
            await post("/api/ngfw/vpn/config", { seccion: "wireguard", datos });
            toast("Configuración WireGuard guardada");
            await refrescarNGFW(true);
        });
    });

    $("#form-vpn-peer").addEventListener("submit", (ev) => {
        ev.preventDefault();
        const body = {
            nombre: valor("peer-nombre"),
            clave_publica: valor("peer-clave"),
            ip_permitida: valor("peer-ip") || "0.0.0.0/0",
        };
        const psk = valor("peer-psk");
        if (psk) body.preshared_key = psk;
        accionNGFW("peer-add", async () => {
            await post("/api/ngfw/vpn/peer", body);
            $("#form-vpn-peer").reset();
            toast("Peer añadido");
            await refrescarNGFW(true);
        });
    });

    $("#form-vpn-openvpn").addEventListener("submit", (ev) => {
        ev.preventDefault();
        const datos = {
            puerto: valorNumero("ovpn-puerto"),
            protocolo: valor("ovpn-protocolo"),
            subred: valor("ovpn-subred"),
            cifrado: valor("ovpn-cifrado"),
            ca: valor("ovpn-ca"),
            certificado: valor("ovpn-cert"),
            clave_certificado: valor("ovpn-key"),
            dh: valor("ovpn-dh"),
            extra: valor("ovpn-extra"),
        };
        accionNGFW("ovpn-config", async () => {
            await post("/api/ngfw/vpn/config", { seccion: "openvpn", datos });
            toast("Configuración OpenVPN guardada");
            await refrescarNGFW(true);
        });
    });

    $("#form-vpn-ipsec").addEventListener("submit", (ev) => {
        ev.preventDefault();
        const datos = {
            gateway: valor("ipsec-gateway"),
            subred_local: valor("ipsec-local"),
            subred_remota: valor("ipsec-remota"),
            propuesta: valor("ipsec-propuesta"),
            interfaz: valor("ipsec-interfaz"),
        };
        const psk = valor("ipsec-psk");
        if (psk) datos.psk = psk;
        accionNGFW("ipsec-config", async () => {
            await post("/api/ngfw/vpn/config", { seccion: "ipsec", datos });
            toast("Configuración IPsec guardada");
            await refrescarNGFW(true);
        });
    });

    $("#form-ngfw-auditoria-filtros").addEventListener("submit", (ev) => {
        ev.preventDefault();
        estado.auditoria.filtros = {
            accion: valor("aud-filtro-accion"),
            etapa: valor("aud-filtro-etapa"),
            q: valor("aud-filtro-q"),
        };
        estado.auditoria.mostrar = 100;
        cargarAuditoria(false);
    });

    $("#form-ngfw-simulador").addEventListener("submit", (ev) => {
        ev.preventDefault();
        const body = {
            protocolo: valor("sim-protocolo"),
            ip_origen: valor("sim-ip-origen"),
            puerto_origen: valorNumero("sim-puerto-origen"),
            ip_destino: valor("sim-ip-destino"),
            puerto_destino: valorNumero("sim-puerto-destino"),
            flags: valor("sim-flags") || undefined,
            dominio: valor("sim-dominio") || undefined,
            payload: valor("sim-payload") || "",
            auditar: false,
        };
        accionNGFW("simular", async () => {
            const res = await post("/api/ngfw/evaluar", body);
            const r = res.resultado || {};
            const ok = !!r.permitido;
            const resumen = [
                `<div class="result-line"><span class="tag ${ok ? "t-green" : "t-red"}">${icon(ok ? "check" : "ban")}${ok ? "PERMITIDO" : "BLOQUEADO"}</span><span class="tag t-muted">${esc(r.etapa || "")}</span><span class="tag t-cyan">Zonas: ${esc((r.zonas || {}).origen || "—")} → ${esc((r.zonas || {}).destino || "—")}</span></div>`,
                `<p><strong>Motivo:</strong> ${esc(r.motivo || "—")}</p>`,
                `<p><strong>Regla:</strong> ${esc(r.regla || "—")}</p>`,
                r.aplicacion ? `<p><strong>Aplicación:</strong> ${esc(r.aplicacion.nombre || r.aplicacion.id || "")}</p>` : "",
                r.dominio ? `<p><strong>Dominio:</strong> ${esc(r.dominio)}</p>` : "",
                (r.hallazgos || []).length ? `<p><strong>Hallazgos IPS:</strong> ${r.hallazgos.map((h) => esc(h.nombre || h.id)).join(", ")}</p>` : "",
                `<pre class="code-block">${esc(JSON.stringify(r, null, 2))}</pre>`,
            ].join("");
            $("#ngfw-sim-resultado").innerHTML = resumen;
        });
    });
}

/* ------------------------------------------------------------ navegación */
function cambiarVista(vista) {
    if (!VISTAS[vista]) vista = "panel";
    estado.vista = vista;
    $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === vista));
    $$(".view").forEach((s) => s.classList.toggle("active", s.id === "view-" + vista));
    setText("view-title", VISTAS[vista].title);
    setText("view-subtitle", VISTAS[vista].sub);
    if (vista === "escaneos") {
        const input = $("#scan-puertos");
        if (input) setTimeout(() => input.focus({ preventScroll: true }), 50);
    }
    if (location.hash !== "#" + vista) {
        try { history.replaceState(null, "", "#" + vista); } catch (e) { /* file:// */ }
    }
    if (estado.data) asegurarListas(estado.data);
    if (vista === "ngfw") {
        refrescarNGFW(true);
        if (estado.ngfwTab === "auditoria") cargarAuditoria(false);
    }
    if (vista === "discord") refrescarDiscord(true);
    window.scrollTo(0, 0);
}

/* ------------------------------------------------------------ acciones */
async function accion(clave, fn) {
    if (estado.ocupado[clave]) return;
    estado.ocupado[clave] = true;
    try {
        await fn();
    } catch (e) {
        toast(e.message || "Error inesperado", "error");
    } finally {
        estado.ocupado[clave] = false;
    }
}

function enlazarEventos() {
    $("#nav").addEventListener("click", (ev) => {
        const btn = ev.target.closest(".nav-item");
        if (btn) cambiarVista(btn.dataset.view);
    });

    document.addEventListener("click", (ev) => {
        const goto = ev.target.closest("[data-goto]");
        if (goto) {
            cambiarVista(goto.dataset.goto);
            return;
        }
        const mas = ev.target.closest("[data-mas]");
        if (mas) {
            const nombre = mas.dataset.mas;
            const lista = estado.listas[nombre];
            if (!lista) return;
            lista.mostrar += LIMITE_LISTA;
            lista.firma = "";
            asegurarListas(estado.data);
            return;
        }
        const resolver = ev.target.closest("[data-resolver]");
        if (resolver) {
            const id = Number(resolver.dataset.resolver);
            accion("resolver", async () => {
                await post("/api/alertas/resolver", { id });
                reiniciarLista("alertas", false);
                toast("Alerta resuelta");
                await refrescar();
            });
            return;
        }
        const desbloquear = ev.target.closest("[data-desbloquear]");
        if (desbloquear) {
            const ip = desbloquear.dataset.desbloquear;
            accion("desbloquear", async () => {
                await post("/api/desbloquear", { ip });
                reiniciarLista("respuestas");
                toast(`IP ${ip} desbloqueada`);
                await refrescar();
            });
        }
    });

    $("#btn-tema").addEventListener("click", () => {
        aplicarTema(temaActual() === "dark" ? "light" : "dark");
    });

    $("#btn-escanear-top").addEventListener("click", () => {
        cambiarVista("escaneos");
    });

    $("#filtro-alertas").addEventListener("click", (ev) => {
        const btn = ev.target.closest("button[data-estado]");
        if (!btn) return;
        estado.filtroAlertas = btn.dataset.estado;
        $$("#filtro-alertas button").forEach((b) => b.classList.toggle("active", b === btn));
        reiniciarLista("alertas");
        renderAlertasLista();
        renderFooter("alertas");
        if (estado.data) asegurarListas(estado.data);
    });

    $("#btn-resolver-todas").addEventListener("click", () => {
        if (!confirm("¿Resolver todas las alertas activas?")) return;
        accion("resolver-todas", async () => {
            const res = await post("/api/alertas/resolver", { todas: true });
            reiniciarLista("alertas", false);
            toast(`${res.resueltas || 0} alertas resueltas`);
            await refrescar();
        });
    });

    $("#quick-ports").addEventListener("click", (ev) => {
        const btn = ev.target.closest("button[data-ports]");
        if (!btn) return;
        $("#scan-puertos").value = btn.dataset.ports;
    });

    $("#btn-lanzar-scan").addEventListener("click", () => {
        const objetivo = $("#scan-objetivo").value.trim() || "127.0.0.1";
        const puertos = $("#scan-puertos").value.trim() || "1-2000";
        const boton = $("#btn-lanzar-scan");
        accion("escanear", async () => {
            boton.disabled = true;
            try {
                await post("/api/escanear", { objetivo, puertos });
                toast("Escaneo Nmap lanzado");
                await refrescar();
            } finally {
                boton.disabled = false;
            }
        });
    });

    $("#form-bloquear").addEventListener("submit", (ev) => {
        ev.preventDefault();
        const ip = $("#bloquear-ip").value.trim();
        const motivo = $("#bloquear-motivo").value.trim() || "Bloqueo manual";
        if (!ip) {
            toast("Introduce una IP para bloquear", "error");
            return;
        }
        accion("bloquear", async () => {
            await post("/api/bloquear", { ip, motivo, duracion: 1800 });
            reiniciarLista("respuestas");
            toast(`IP ${ip} bloqueada durante 30 min`);
            $("#bloquear-ip").value = "";
            $("#bloquear-motivo").value = "";
            await refrescar();
        });
    });

    $("#sw-protegido").addEventListener("click", () => {
        if (!estado.data) return;
        const nuevo = !estado.data.proteccion.protegido;
        accion("sw-protegido", async () => {
            await post("/api/proteccion", { protegido: nuevo });
            reiniciarLista("respuestas");
            toast(nuevo ? "Protección en tiempo real activada" : "Protección en tiempo real desactivada");
            await refrescar();
        });
    });

    $("#sw-auto").addEventListener("click", () => {
        if (!estado.data) return;
        const nuevo = !estado.data.proteccion.auto_respuesta;
        accion("sw-auto", async () => {
            await post("/api/proteccion", { auto_respuesta: nuevo });
            reiniciarLista("respuestas");
            toast(nuevo ? "Respuesta automática activada" : "Respuesta automática desactivada");
            await refrescar();
        });
    });

    $("#btn-limpiar").addEventListener("click", () => {
        if (!confirm("¿Eliminar todos los eventos, alertas y escaneos almacenados?")) return;
        accion("limpiar", async () => {
            await post("/api/limpiar", { que: "todo" });
            Object.keys(estado.listas).forEach((nombre) => reiniciarLista(nombre));
            estado.cache = {};
            toast("Historial eliminado");
            await refrescar();
        });
    });

    enlazarEventosDiscord();
    enlazarEventosNGFW();
}

/* ------------------------------------------------------------ inicio */
document.addEventListener("DOMContentLoaded", () => {
    aplicarTema(temaActual(), false);
    enlazarEventos();
    const inicial = location.hash.replace("#", "");
    if (VISTAS[inicial]) cambiarVista(inicial);
    window.addEventListener("hashchange", () => {
        const v = location.hash.replace("#", "");
        if (VISTAS[v] && v !== estado.vista) cambiarVista(v);
    });
    refrescar();
    setInterval(refrescar, 1500);
    setInterval(() => {
        if (estado.vista === "proteccion" && estado.data) renderProteccion(estado.data);
    }, 1000);
    setInterval(() => {
        if (estado.vista === "ngfw") refrescarNGFW(false);
        if (estado.vista === "discord") refrescarDiscord(false);
    }, 2500);
});
