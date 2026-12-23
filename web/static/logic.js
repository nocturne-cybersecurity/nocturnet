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
};

const VISTAS = {
    panel: { title: "Panel de control", sub: "Resumen de la actividad detectada" },
    alertas: { title: "Alertas de seguridad", sub: "Detecciones del motor ordenadas por severidad" },
    escaneos: { title: "Escaneos", sub: "Escaneos Nmap y barridos de puertos detectados" },
    bots: { title: "Bots y tráfico automatizado", sub: "Crawlers, buscadores y herramientas automatizadas" },
    hacking: { title: "Intentos de hacking", sub: "Payloads maliciosos, exploits y fuerza bruta" },
    proteccion: { title: "Protección", sub: "Firewall, bloqueos y respuestas automáticas" },
};

const LIMITE_LISTA = 150;

const estado = {
    data: null,
    vista: "panel",
    filtroAlertas: "activa",
    cache: {},
    polling: false,
    ocupado: {},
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
});
