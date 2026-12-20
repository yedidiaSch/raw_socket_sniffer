// Benchmarks page: one results file (A), optionally compared with another of the same mode (B).
// Vanilla JS + inline SVG. Unmeasured metrics are null and shown as "—", never as 0.
"use strict";

const $ = (id) => document.getElementById(id);
const SVGNS = "http://www.w3.org/2000/svg";
const CAT = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23"]; // validated dark order
const SEQ = ["#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac"];             // one hue, light -> dark

const MODE_INFO = {
  "offline-pipeline": {
    name: "In-memory pipeline",
    note: "Synthetic packets fed straight into the processing path (parser, flow table, control thread), no kernel involved. " +
          "It isolates the cost of the analysis itself. ns/packet is wall time per packet on one worker.",
    x: "flows per worker",
  },
  "offline-pcap": {
    name: "PCAP replay",
    note: "A synthetic capture file, mapped into memory and replayed through the full analysis path. " +
          "It shows analysis capacity, not a link rate. ns/packet is CPU time per packet.",
    x: "flows in the capture",
  },
  "offline-wifi": {
    name: "Monitor mode (WiFi replay)",
    note: "A synthetic 802.11 capture (radiotap) replayed through the monitor-mode path: frame parser and WiFi tracker " +
          "(access points, clients, open / hidden / evil-twin / karma networks, deauth floods). Every run is checked against the " +
          "scenario's known answer. One thread: the tracker is single-threaded. ns/packet is CPU time per frame.",
    x: "stations (APs + clients)",
  },
  "live-veth": {
    name: "Live capture (veth)",
    note: "Real packets from kernel pktgen over a veth pair, received by each capture backend. " +
          "Throughput is the highest offered rate with no drops.",
    x: "flows",
  },
};

let FILES = [];          // listing from the API
const CACHE = new Map(); // name -> parsed file
const state = { mode: null, a: null, b: null, size: null };

// ---------- formatting ----------
function fmtFlows(n) {
  if (n == null) return "—";
  const units = [[1 << 30, "G"], [1 << 20, "M"], [1 << 10, "K"]];
  for (const [u, s] of units) if (n >= u && n % u === 0) return n / u + s;
  if (n >= 1e6) return (n / 1e6).toFixed(1) + "M";
  if (n >= 1e3) return (n / 1e3).toFixed(1) + "k";
  return String(n);
}
function fmtMpps(v) { return v == null ? "—" : v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2); }
function fmtNs(v) { return v == null ? "—" : v >= 100 ? v.toFixed(0) : v.toFixed(1); }
function fmtNum(v, d = 2) {
  if (v == null || (typeof v === "number" && !isFinite(v))) return "—";
  if (typeof v !== "number") return typeof v === "object" ? JSON.stringify(v) : String(v);
  return Math.abs(v) >= 1000 ? Math.round(v).toLocaleString("en-US") : (+v.toFixed(d)).toString();
}
function sizeLabel(s) { return s === "imix" ? "IMIX" : s === "wifi" ? "802.11 mix" : s + " B"; }
// unit of the x dimension, in words
function xUnit(per) { return per ? "flows/worker" : state.mode === "offline-wifi" ? "stations" : "flows"; }
function esc(s) { return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])); }

// ---------- data ----------
async function getJSON(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(url + ": " + r.status);
  return r.json();
}
async function loadFile(name) {
  if (!name) return null;
  if (!CACHE.has(name)) CACHE.set(name, await getJSON("/api/bench/results/" + encodeURIComponent(name)));
  return CACHE.get(name);
}

// One normalized row per run.
function rowsOf(doc) {
  if (!doc || !Array.isArray(doc.runs)) return [];
  return doc.runs.map((r) => {
    const m = r.metrics || {}, p = r.params || {};
    // A lossless rate only counts if it was really offered: older live files stored the requested rate.
    const trusted = m.lossless_max_pps != null && (p.lossless_basis === "achieved" || m.lossless_max_pps <= 1.2 * (m.pps || 0));
    const limited = p.generator_limited === true || (m.lossless_max_pps != null && !trusted);
    const best = trusted && !limited ? m.lossless_max_pps : m.pps;
    return {
      limited,
      backend: r.backend, workers: r.workers, size: String(r.pkt_size), flows: r.flows,
      x: p.flows_per_worker != null ? p.flows_per_worker : r.flows,
      mpps: best == null ? null : best / 1e6,
      ns: m.ns_per_pkt, m, p, raw: r,
    };
  });
}
const uniq = (a) => [...new Set(a)];
const sortNum = (a) => a.slice().sort((x, y) => x - y);
const key = (...parts) => parts.join("|");

function xIsPerWorker(rows) { return rows.some((r) => r.p.flows_per_worker != null); }
function xLabel(rows) {
  if (xIsPerWorker(rows)) return "flows per worker";
  return (MODE_INFO[state.mode] || {}).x || "flows";
}

// ---------- tooltip ----------
const tip = $("tip");
function showTip(ev, title, rows) {
  tip.innerHTML = `<div class="t">${esc(title)}</div>` +
    rows.map(([k, v]) => `<div class="r"><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join("");
  tip.style.display = "block";
  const pad = 14, w = tip.offsetWidth, h = tip.offsetHeight;
  let x = ev.clientX + pad, y = ev.clientY + pad;
  if (x + w > innerWidth - 8) x = ev.clientX - w - pad;
  if (y + h > innerHeight - 8) y = ev.clientY - h - pad;
  tip.style.left = x + "px"; tip.style.top = y + "px";
}
function hideTip() { tip.style.display = "none"; }

// ---------- SVG helpers ----------
function el(tag, attrs = {}, parent) {
  const n = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  if (parent) parent.appendChild(n);
  return n;
}
function niceMax(v) {
  if (!(v > 0)) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]) if (m * p >= v * 1.05) return m * p;
  return 10 * p;
}
function emptyChart(host, msg) {
  host.innerHTML = "";
  const W = Math.max(420, Math.round(host.clientWidth || 720));
  const svg = el("svg", { viewBox: `0 0 ${W} 120` }, host);
  const t = el("text", { x: W / 2, y: 64, "text-anchor": "middle", class: "na" }, svg);
  t.textContent = msg;
}

/**
 * Line chart. series: [{label, color, dash, points:[{x, y, row}]}]
 * opts: {xs (tick values), xLog, xFmt, xTitle, yTitle, yFmt, ideal: [{color, points}], tipRows(row)}
 */
function lineChart(host, series, opts) {
  host.innerHTML = "";
  const W = Math.max(420, Math.round(host.clientWidth || 720)), H = W > 640 ? 330 : 300;
  const M = { l: 58, r: opts.rightPad || 112, t: 16, b: 48 };
  const iw = W - M.l - M.r, ih = H - M.t - M.b;
  const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, role: "img" }, host);
  const all = series.flatMap((s) => s.points).concat((opts.ideal || []).flatMap((s) => s.points));
  const ymax = niceMax(Math.max(...all.map((p) => p.y)));
  const xs = opts.xs;
  const lo = opts.xLog ? Math.log2(xs[0]) : xs[0], hi = opts.xLog ? Math.log2(xs[xs.length - 1]) : xs[xs.length - 1];
  const sx = (x) => {
    const v = opts.xLog ? Math.log2(x) : x;
    return M.l + (hi === lo ? iw / 2 : ((v - lo) / (hi - lo)) * iw);
  };
  const sy = (y) => M.t + ih - (y / ymax) * ih;

  // grid + y axis
  for (let i = 0; i <= 5; i++) {
    const v = (ymax / 5) * i, y = sy(v);
    el("line", { x1: M.l, x2: M.l + iw, y1: y, y2: y, stroke: i ? "var(--grid)" : "var(--axis)" }, svg);
    const t = el("text", { x: M.l - 8, y: y + 4, "text-anchor": "end" }, svg);
    t.textContent = opts.yFmt ? opts.yFmt(v) : fmtNum(v, 1);
  }
  for (const x of xs) {
    const t = el("text", { x: sx(x), y: M.t + ih + 18, "text-anchor": "middle" }, svg);
    t.textContent = opts.xFmt(x);
  }
  el("text", { x: M.l + iw / 2, y: H - 8, "text-anchor": "middle", class: "axis-title" }, svg).textContent = opts.xTitle;
  el("text", { x: 14, y: M.t + ih / 2, "text-anchor": "middle", class: "axis-title",
               transform: `rotate(-90 14 ${M.t + ih / 2})` }, svg).textContent = opts.yTitle;

  const path = (pts) => pts.map((p, i) => (i ? "L" : "M") + sx(p.x).toFixed(1) + "," + sy(p.y).toFixed(1)).join("");
  for (const s of opts.ideal || [])
    el("path", { d: path(s.points), fill: "none", stroke: s.color, "stroke-width": 1.5, "stroke-dasharray": "2 4", opacity: 0.8 }, svg);
  for (const s of series) {
    el("path", { d: path(s.points), fill: "none", stroke: s.color, "stroke-width": 2,
                 "stroke-dasharray": s.dash ? "6 4" : "none", opacity: s.dash ? 0.75 : 1,
                 "stroke-linejoin": "round", "stroke-linecap": "round" }, svg);
    for (const p of s.points)
      el("circle", { cx: sx(p.x), cy: sy(p.y), r: s.dash ? 3.5 : 4.5, fill: s.dash ? "var(--surface)" : s.color,
                     stroke: s.dash ? s.color : "var(--surface)", "stroke-width": 2 }, svg);
  }

  // direct labels at line ends (solid series only), pushed apart so they never overlap
  const ends = series.filter((s) => !s.dash && s.points.length).map((s) => {
    const p = s.points[s.points.length - 1];
    return { s, x: sx(p.x) + 10, y: sy(p.y) + 4 };
  }).sort((a, b) => a.y - b.y);
  for (let i = 1; i < ends.length; i++) if (ends[i].y - ends[i - 1].y < 15) ends[i].y = ends[i - 1].y + 15;
  for (const e of ends) {
    const t = el("text", { x: e.x, y: e.y, class: "end-label" }, svg);
    t.textContent = e.s.label;
  }

  // crosshair + tooltip at the nearest x
  const cross = el("line", { y1: M.t, y2: M.t + ih, stroke: "var(--ink-3)", "stroke-dasharray": "3 3", visibility: "hidden" }, svg);
  const hit = el("rect", { x: M.l, y: M.t, width: iw, height: ih, fill: "transparent" }, svg);
  hit.addEventListener("mousemove", (ev) => {
    const r = svg.getBoundingClientRect(), px = ((ev.clientX - r.left) / r.width) * W;
    let best = xs[0];
    for (const x of xs) if (Math.abs(sx(x) - px) < Math.abs(sx(best) - px)) best = x;
    cross.setAttribute("x1", sx(best)); cross.setAttribute("x2", sx(best)); cross.setAttribute("visibility", "visible");
    const rows = [];
    for (const s of series) {
      const p = s.points.find((q) => q.x === best);
      if (p) rows.push(opts.tipRow ? opts.tipRow(s, p) : [s.label, (opts.yFmt || fmtNum)(p.y) + (opts.yUnit || "")]);
    }
    showTip(ev, `${opts.xFmt(best)} ${opts.xTitle}`, rows);
  });
  hit.addEventListener("mouseleave", () => { cross.setAttribute("visibility", "hidden"); hideTip(); });
}

function legend(host, items) {
  host.innerHTML = items.map((i) =>
    `<span><i class="${i.cls || ""}" style="border-color:${i.color || ""}"></i>${esc(i.label)}</span>`).join("");
}

// ---------- sections ----------
function renderModes() {
  const modes = uniq(FILES.map((f) => f.mode)).filter(Boolean);
  $("modes").innerHTML = modes.map((m) => {
    const n = FILES.filter((f) => f.mode === m).length;
    return `<button role="tab" data-mode="${esc(m)}" aria-selected="${m === state.mode}">` +
           `${esc((MODE_INFO[m] || { name: m }).name)}<span class="count">${n}</span></button>`;
  }).join("");
  for (const b of $("modes").querySelectorAll("button"))
    b.onclick = () => { selectMode(b.dataset.mode); };
}

function fileOption(f) {
  const d = (f.created || "").replace("T", " ").slice(0, 16);
  return `${d} · ${f.label || f.name}`;
}
function renderPickers() {
  const inMode = FILES.filter((f) => f.mode === state.mode);
  $("pick-a").innerHTML = inMode.map((f) => `<option value="${esc(f.name)}">${esc(fileOption(f))}</option>`).join("");
  $("pick-a").value = state.a;
  $("pick-b").innerHTML = `<option value="">nothing</option>` + inMode.filter((f) => f.name !== state.a)
    .map((f) => `<option value="${esc(f.name)}">${esc(fileOption(f))}</option>`).join("");
  $("pick-b").value = state.b || "";
  $("pick-b").disabled = inMode.length < 2;
}

function renderFilters(rows) {
  const sizes = uniq(rows.map((r) => r.size));
  if (!sizes.includes(state.size)) state.size = sizes.includes("64") ? "64" : sizes[0];
  const host = $("filters");
  if (sizes.length < 2) { host.innerHTML = ""; return; }
  host.innerHTML = `<label>Packet size<div class="bx-seg">` + sizes.map((s) =>
    `<button data-size="${esc(s)}" aria-pressed="${s === state.size}">${esc(sizeLabel(s))}</button>`).join("") + `</div></label>`;
  for (const b of host.querySelectorAll("button")) b.onclick = () => { state.size = b.dataset.size; render(); };
}

function tile(k, v, unit, d, delta) {
  return `<div class="bx-tile"><div class="k">${esc(k)}</div>` +
         `<div class="v">${esc(v)}${unit ? `<small>${esc(unit)}</small>` : ""}${delta || ""}</div>` +
         `<div class="d">${d}</div></div>`;
}
function deltaHtml(a, b, higherIsBetter) {
  if (a == null || b == null || !b) return "";
  const pct = ((a - b) / b) * 100;
  if (Math.abs(pct) < 0.5) return `<span class="delta">±0% vs B</span>`;
  const good = higherIsBetter ? pct > 0 : pct < 0;
  return `<span class="delta ${good ? "up" : "down"}">${pct > 0 ? "+" : ""}${pct.toFixed(0)}% vs B</span>`;
}
function cfg(r, perWorker) {
  const parts = [`${r.workers} worker${r.workers > 1 ? "s" : ""}`, `${fmtFlows(r.x)} ${xUnit(perWorker)}`];
  if (uniq(CUR.rows.map((q) => q.backend)).length > 1) parts.unshift(r.backend);
  return parts.join(" · ");
}

function renderTiles(rows, rowsB) {
  const per = xIsPerWorker(rows);
  const ok = rows.filter((r) => r.mpps != null);
  const limited = rows.some((r) => r.limited);
  const findB = (r) => rowsB.find((q) => q.backend === r.backend && q.workers === r.workers && q.x === r.x);
  const bes = uniq(rows.map((r) => r.backend));
  let html = "";

  const peak = ok.reduce((a, r) => (!a || r.mpps > a.mpps ? r : a), null);
  if (limited) html += peak ? tile("Offered load", fmtMpps(peak.mpps), "Mpps",
      "the most the generator could send: the receivers were never saturated") : tile("Offered load", "—", "", "not measured");
  else html += peak ? tile("Peak throughput", fmtMpps(peak.mpps), "Mpps", cfg(peak, per), deltaHtml(peak.mpps, (findB(peak) || {}).mpps, true))
                    : tile("Peak throughput", "—", "", "not measured");

  const withNs = rows.filter((r) => r.ns != null);
  const cheap = withNs.reduce((a, r) => (!a || r.ns < a.ns ? r : a), null);
  html += cheap ? tile("Lowest cost per packet", fmtNs(cheap.ns), "ns", cfg(cheap, per), deltaHtml(cheap.ns, (findB(cheap) || {}).ns, false))
                : tile("Lowest cost per packet", "—", "", "not measured");

  const xs = sortNum(uniq(withNs.map((r) => r.x)));
  const w0 = withNs.length ? Math.min(...withNs.map((r) => r.workers)) : 1;
  if (bes.length >= 2 && withNs.length) {
    // several backends: how far apart are the cheapest and the dearest, same worker count
    const at = withNs.filter((r) => r.workers === w0 && r.x === xs[0]);
    const lo = at.reduce((a, r) => (!a || r.ns < a.ns ? r : a), null), hi = at.reduce((a, r) => (!a || r.ns > a.ns ? r : a), null);
    html += lo && hi && lo !== hi ? tile("Backend gap", "×" + (hi.ns / lo.ns).toFixed(1), "CPU",
      `${esc(lo.backend)} ${fmtNs(lo.ns)} ns vs ${esc(hi.backend)} ${fmtNs(hi.ns)} ns per packet (${w0} worker${w0 > 1 ? "s" : ""})`)
      : tile("Backend gap", "—", "", "needs two backends at the same config");
  } else if (xs.length >= 2) {
    const be = withNs[0].backend;
    const a = withNs.find((r) => r.backend === be && r.workers === w0 && r.x === xs[0]);
    const b = withNs.find((r) => r.backend === be && r.workers === w0 && r.x === xs[xs.length - 1]);
    html += a && b ? tile(state.mode === "offline-wifi" ? "Cost of a bigger network" : "Memory wall", "×" + (b.ns / a.ns).toFixed(1), "slower",
      `${fmtNs(a.ns)} → ${fmtNs(b.ns)} ns per packet from ${fmtFlows(a.x)} to ${fmtFlows(b.x)} ${xUnit(per)} (${w0} worker${w0 > 1 ? "s" : ""})`)
      : tile("Memory wall", "—", "", "needs the same config at two flow counts");
  } else html += tile("Memory wall", "—", "", "this run has a single flow count");

  const ws = sortNum(uniq(ok.map((r) => r.workers)));
  if (limited) html += tile("Scaling", "—", "", "not measurable: throughput was set by the generator, not by the capture threads");
  else if (ws.length >= 2) {
    const x0 = sortNum(uniq(ok.map((r) => r.x)))[0], be = ok[0].backend;
    const lo = ok.find((r) => r.backend === be && r.x === x0 && r.workers === ws[0]);
    const hi = ok.find((r) => r.backend === be && r.x === x0 && r.workers === ws[ws.length - 1]);
    if (lo && hi) {
      const sp = hi.mpps / lo.mpps, eff = (sp / (hi.workers / lo.workers)) * 100;
      html += tile("Scaling", sp.toFixed(1) + "×", "", `${hi.workers} workers vs ${lo.workers}: ${eff.toFixed(0)}% of linear at ${fmtFlows(x0)} ${xUnit(per)}`);
    } else html += tile("Scaling", "—", "", "needs the same config at two worker counts");
  } else html += tile("Scaling", "—", "", "this run has a single worker count");

  $("tiles").innerHTML = html;
  $("limited").hidden = !limited;
}

// Which chart cards show, and how wide, before any chart measures its width.
function layout(rows) {
  const xs = uniq(rows.filter((r) => r.ns != null).map((r) => r.x));
  const ok = rows.filter((r) => r.mpps != null);
  const showWall = xs.length >= 2;
  const showScale = uniq(ok.map((r) => r.workers)).length >= 2 && !ok.some((r) => r.limited);
  $("card-wall").hidden = !showWall;
  $("card-scale").hidden = !showScale;
  $("card-wall").classList.toggle("bx-full", !showScale);
  $("card-scale").classList.toggle("bx-full", !showWall);
  const wifi = state.mode === "offline-wifi";
  $("wall-title").textContent = wifi ? "Cost as the network grows" : "The memory wall";
  $("wall-sub").textContent = wifi
    ? "CPU per frame as the tracker sees more access points and clients. Lower is better."
    : "Cost per packet as the flow table grows past the CPU caches. Lower is better.";
}

function renderWall(rows, rowsB) {
  const host = $("chart-wall"), lg = $("legend-wall");
  const withNs = rows.filter((r) => r.ns != null);
  const xs = sortNum(uniq(withNs.map((r) => r.x)));
  if (xs.length < 2) { host.innerHTML = ""; lg.innerHTML = ""; return; }
  const multiBe = uniq(withNs.map((r) => r.backend)).length > 1;
  const groups = uniq(withNs.map((r) => key(r.backend, r.workers)));
  // colour follows the entity: slot by (backend, workers) sorted, independent of filters on other dimensions
  const ids = uniq(CUR.rows.map((r) => key(r.backend, r.workers))).sort((a, b) => {
    const [ba, wa] = a.split("|"), [bb, wb] = b.split("|");
    return ba === bb ? +wa - +wb : ba < bb ? -1 : 1;
  });
  const color = (g) => CAT[ids.indexOf(g) % CAT.length];
  const mk = (rs, g, dash) => {
    const [be, w] = g.split("|");
    const pts = sortNum(uniq(rs.filter((r) => key(r.backend, r.workers) === g).map((r) => r.x)))
      .map((x) => { const r = rs.find((q) => key(q.backend, q.workers) === g && q.x === x); return { x, y: r.ns, row: r }; });
    return { label: (multiBe ? be + " · " : "") + `${w} worker${w > 1 ? "s" : ""}` + (dash ? " (B)" : ""), color: color(g), dash, points: pts };
  };
  const series = groups.map((g) => mk(withNs, g, false));
  const bNs = rowsB.filter((r) => r.ns != null);
  for (const g of groups) if (bNs.some((r) => key(r.backend, r.workers) === g)) series.push(mk(bNs, g, true));
  lineChart(host, series, {
    xs, xLog: true, xFmt: fmtFlows, xTitle: xLabel(rows), yTitle: "ns per packet", yFmt: (v) => fmtNs(v), yUnit: " ns",
  });
  const items = groups.map((g) => ({ label: series.find((s) => !s.dash && s.color === color(g)).label, color: color(g) }));
  if (rowsB.length) items.push({ label: "compare run (B)", cls: "dash", color: "var(--ink-2)" });
  legend(lg, items);
}

function renderScale(rows, rowsB) {
  const host = $("chart-scale"), lg = $("legend-scale");
  const ok = rows.filter((r) => r.mpps != null);
  const ws = sortNum(uniq(ok.map((r) => r.workers)));
  if (ws.length < 2) { host.innerHTML = ""; lg.innerHTML = ""; return; }
  if (ok.some((r) => r.limited)) { host.innerHTML = ""; lg.innerHTML = ""; return; }
  const multiBe = uniq(ok.map((r) => r.backend)).length > 1;
  const allX = sortNum(uniq(CUR.rows.map((r) => r.x)));
  const byKey = (a, b) => {
    const [ba, xa] = a.split("|"), [bb, xb] = b.split("|");
    return ba === bb ? +xa - +xb : ba < bb ? -1 : 1;
  };
  const groups = uniq(ok.map((r) => key(r.backend, r.x))).sort(byKey);
  const beIds = uniq(CUR.rows.map((r) => r.backend)).sort();
  // one backend: flow count is an ordered magnitude -> one-hue ramp; several backends: categorical by backend
  const color = (g) => {
    const [be, x] = g.split("|");
    if (!multiBe) {
      const i = allX.indexOf(+x), n = allX.length;
      return SEQ[n <= 1 ? 2 : Math.round((i / (n - 1)) * (Math.min(n, SEQ.length) - 1))];
    }
    return CAT[beIds.indexOf(be) % CAT.length];
  };
  const per = xIsPerWorker(rows);
  // speedup relative to the same config with the fewest workers: every flow count shares one scale
  const mk = (rs, g, dash) => {
    const [be, x] = g.split("|");
    const pts = ws.map((w) => rs.find((r) => key(r.backend, r.x) === g && r.workers === w)).filter(Boolean);
    const base = pts.find((r) => r.workers === ws[0]);
    return { label: (multiBe ? be + " · " : "") + fmtFlows(+x) + (per ? "/worker" : " flows") + (dash ? " (B)" : ""),
             color: color(g), dash, points: base ? pts.map((r) => ({ x: r.workers, y: r.mpps / base.mpps, row: r })) : [] };
  };
  const series = groups.map((g) => mk(ok, g, false)).filter((s) => s.points.length);
  const okB = rowsB.filter((r) => r.mpps != null);
  for (const g of groups) if (okB.some((r) => key(r.backend, r.x) === g)) series.push(mk(okB, g, true));
  const ideal = [{ color: "var(--ink-2)", points: ws.map((w) => ({ x: w, y: w / ws[0] })) }];
  lineChart(host, series.filter((s) => s.points.length), {
    xs: ws, xLog: false, xFmt: (w) => String(w), xTitle: "capture threads (workers)",
    yTitle: `speedup vs ${ws[0]} worker${ws[0] > 1 ? "s" : ""}`, yFmt: (v) => v.toFixed(1) + "×", yUnit: "",
    ideal, rightPad: 104,
    tipRow: (s, p) => [s.label, `${p.y.toFixed(2)}× · ${fmtMpps(p.row.mpps)} Mpps`],
  });
  const items = series.filter((s) => !s.dash).map((s) => ({ label: s.label, color: s.color }));
  items.push({ label: "perfect linear scaling", cls: "dot" });
  if (rowsB.length) items.push({ label: "compare run (B)", cls: "dash", color: "var(--ink-2)" });
  legend(lg, items);
}

function renderMatrix(rows, rowsB) {
  const per = xIsPerWorker(rows);
  const limited = rows.some((r) => r.limited);
  // generator-limited live runs: throughput says nothing about the backend, CPU per packet does
  const metric = limited ? "ns" : "mpps";
  const ok = rows.filter((r) => r[metric] != null);
  const multiBe = uniq(ok.map((r) => r.backend)).length > 1;
  const multiX = uniq(ok.map((r) => r.x)).length > 1;
  const ws = sortNum(uniq(ok.map((r) => r.workers)));
  const rk = uniq(ok.map((r) => key(r.backend, r.x))).sort((a, b) => {
    const [ba, xa] = a.split("|"), [bb, xb] = b.split("|");
    return ba === bb ? +xa - +xb : ba < bb ? -1 : 1;
  });
  const vals = ok.map((r) => r[metric]);
  const max = Math.max(...vals), min = Math.min(...vals);
  const live = state.mode === "live-veth";
  if (limited) {
    $("matrix-title").textContent = "CPU cost per packet";
    $("matrix-sub").textContent = "Nanoseconds of CPU per captured packet at the same offered load. Darker is cheaper; the rate actually received is below each value.";
  } else {
    $("matrix-title").textContent = live ? "Highest rate with zero drops" : "Throughput matrix";
    $("matrix-sub").textContent = (live ? "Million packets per second really offered without a single drop" :
      "Million packets per second, total over all workers") + ". Darker is faster; ns per packet below each value.";
  }
  const rowHead = multiBe && !multiX ? "Backend" : multiBe ? "Backend · flows" : per ? "Flows per worker" : state.mode === "offline-wifi" ? "Stations" : "Flows";
  let h = `<table class="bx-matrix"><thead><tr><th class="row">${esc(rowHead)}</th>` +
    ws.map((w) => `<th>${w} worker${w > 1 ? "s" : ""}</th>`).join("") + `</tr></thead><tbody>`;
  for (const g of rk) {
    const [be, x] = g.split("|");
    const label = multiBe ? esc(be) + (multiX ? " · " + esc(fmtFlows(+x)) : "") : esc(fmtFlows(+x));
    h += `<tr><th class="row">${label}</th>`;
    for (const w of ws) {
      const r = ok.find((q) => key(q.backend, q.x) === g && q.workers === w);
      if (!r) { h += `<td class="empty">not run</td>`; continue; }
      const v = r[metric];
      // intensity: faster (mpps) or cheaper (ns) is darker; ns spans orders of magnitude -> log scale
      const f = metric === "mpps" ? v / max
        : max === min ? 1 : 1 - (Math.log(v) - Math.log(min)) / (Math.log(max) - Math.log(min));
      const t = 0.12 + 0.78 * f;
      const ink = t > 0.55 ? "#ffffff" : "var(--ink)";
      const b = rowsB.find((q) => q.backend === r.backend && q.x === r.x && q.workers === r.workers && q[metric] != null);
      const d = b ? (r[metric] - b[metric]) / b[metric] * 100 : null;
      const delta = d == null ? "" : ` · ${d >= 0 ? "+" : ""}${d.toFixed(0)}% vs B`;
      const main = metric === "mpps" ? fmtMpps(v) : fmtNs(v) + " ns";
      const sub = metric === "mpps" ? fmtNs(r.ns) + " ns" : fmtMpps(r.mpps) + " Mpps";
      h += `<td data-i="${CUR.rows.indexOf(r)}" style="background:rgba(51,140,237,${t.toFixed(3)});color:${ink}">` +
           `<div class="num">${main}</div><div class="sub">${sub}${delta}</div></td>`;
    }
    h += `</tr>`;
  }
  h += `</tbody></table>`;
  $("matrix").innerHTML = h;
  for (const td of $("matrix").querySelectorAll("td[data-i]")) {
    const r = CUR.rows[+td.dataset.i];
    td.onmousemove = (ev) => {
      const mm = r.p.pps_min_max;
      const rows_ = [[r.limited ? "received" : "throughput", fmtMpps(r.mpps) + " Mpps"], ["per core", fmtMpps(r.m.mpps_per_core) + " Mpps"],
        ["CPU per packet", fmtNs(r.ns) + " ns"], ["bandwidth", fmtNum(r.m.gbps) + " Gbps"]];
      if (Array.isArray(mm)) rows_.push(["range of runs", `${fmtMpps(mm[0] / 1e6)} – ${fmtMpps(mm[1] / 1e6)} Mpps`]);
      if (r.m.drop_pct != null) rows_.push(["drops", fmtNum(r.m.drop_pct) + " %"]);
      if (r.m.kernel_drops != null) rows_.push(["kernel drops", fmtNum(r.m.kernel_drops)]);
      if (r.m.delta_drops != null) rows_.push(["delta drops", fmtNum(r.m.delta_drops)]);
      showTip(ev, cfg(r, per), rows_);
    };
    td.onmouseleave = hideTip;
  }
}

const COLS = [
  ["backend", (r) => r.backend], ["workers", (r) => r.workers], ["size", (r) => r.size],
  ["flows", (r) => r.flows], ["flows/worker", (r) => r.p.flows_per_worker],
  ["Mpps", (r) => r.mpps], ["Mpps/core", (r) => r.m.mpps_per_core], ["ns/pkt", (r) => r.ns],
  ["Gbps", (r) => r.m.gbps], ["drop %", (r) => r.m.drop_pct], ["kernel drops", (r) => r.m.kernel_drops],
  ["delta drops", (r) => r.m.delta_drops], ["lossless max pps", (r) => r.m.lossless_max_pps],
  ["cycles/pkt", (r) => r.m.cycles_per_pkt], ["latency µs", (r) => r.m.latency_us],
];
let sortCol = 0, sortAsc = true;
function renderTable(rows) {
  $("runcount").textContent = `(${rows.length})`;
  $("runs").tHead.innerHTML = "<tr>" + COLS.map(([n], i) =>
    `<th data-i="${i}">${esc(n)}${i === sortCol ? (sortAsc ? " ▲" : " ▼") : ""}</th>`).join("") + "</tr>";
  const get = COLS[sortCol][1];
  const sorted = rows.slice().sort((a, b) => {
    const x = get(a), y = get(b);
    if (x == null) return 1; if (y == null) return -1;
    return (x < y ? -1 : x > y ? 1 : 0) * (sortAsc ? 1 : -1);
  });
  $("runs").tBodies[0].innerHTML = sorted.map((r) => "<tr>" + COLS.map(([n, f]) => {
    const v = f(r);
    if (v == null) return `<td class="nil">—</td>`;
    const s = n === "flows" || n === "flows/worker" ? fmtFlows(v) : n === "Mpps" ? fmtMpps(v) : fmtNum(v);
    return `<td>${esc(s)}</td>`;
  }).join("") + "</tr>").join("");
  for (const th of $("runs").tHead.querySelectorAll("th"))
    th.onclick = () => { const i = +th.dataset.i; sortAsc = i === sortCol ? !sortAsc : true; sortCol = i; renderTable(rows); };
}

function renderMeta(doc) {
  const h = doc.host || {};
  const chip = (k, v) => (v == null || v === "" ? "" : `<span>${esc(k)} <b>${esc(v)}</b></span>`);
  $("meta").innerHTML = chip("cpu", h.cpu) + chip("threads", h.threads) + chip("L3", h.l3) + chip("kernel", h.kernel) +
    chip("governor", h.governor) + chip("commit", (doc.git_sha || "") + (doc.git_dirty ? " (uncommitted changes)" : "")) +
    chip("created", (doc.created || "").replace("T", " ")) + chip("file", CUR.name);
  $("fixture").hidden = !/fixture/i.test(doc.label || "");
  $("dirty").hidden = !doc.git_dirty;
  $("dirty").textContent = "Measured on a working tree with uncommitted changes: the numbers are not tied to a single commit.";
}

// ---------- orchestration ----------
let CUR = { name: null, rows: [] };

async function render() {
  const doc = await loadFile(state.a);
  const docB = await loadFile(state.b);
  CUR = { name: state.a, rows: rowsOf(doc) };
  renderModes();
  renderPickers();
  $("mode-note").textContent = (MODE_INFO[state.mode] || {}).note || "";
  renderFilters(CUR.rows);
  const rows = CUR.rows.filter((r) => r.size === state.size);
  const rowsB = rowsOf(docB).filter((r) => r.size === state.size);
  renderTiles(rows, rowsB);
  layout(rows);
  renderWall(rows, rowsB);
  renderScale(rows, rowsB);
  renderMatrix(rows, rowsB);
  renderTable(CUR.rows);
  renderMeta(doc);
  const q = new URLSearchParams({ a: state.a });
  if (state.b) q.set("b", state.b);
  history.replaceState(null, "", "?" + q);
}

function selectMode(mode, a, b) {
  state.mode = mode;
  const inMode = FILES.filter((f) => f.mode === mode);
  state.a = a && inMode.some((f) => f.name === a) ? a : (inMode[0] || {}).name;
  state.b = b && b !== state.a && inMode.some((f) => f.name === b) ? b : null;
  render().catch(showError);
}

function showError(e) {
  console.error(e);
  $("mode-note").textContent = "Could not load this result file: " + e.message;
}

async function main() {
  try { FILES = await getJSON("/api/bench/results"); } catch (e) { FILES = []; }
  if (!FILES.length) { $("empty").hidden = false; return; }
  $("content").hidden = false;
  $("pick-a").onchange = (e) => { state.a = e.target.value; if (state.b === state.a) state.b = null; render().catch(showError); };
  $("pick-b").onchange = (e) => { state.b = e.target.value || null; render().catch(showError); };
  const q = new URLSearchParams(location.search);
  const a = FILES.find((f) => f.name === q.get("a"));
  selectMode(a ? a.mode : FILES[0].mode, q.get("a"), q.get("b"));
}
let resizeT;
addEventListener("resize", () => { clearTimeout(resizeT); resizeT = setTimeout(() => { if (state.a) render(); }, 150); });
main();
