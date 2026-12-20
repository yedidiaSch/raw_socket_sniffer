"use strict";
/* Benchmarks page: vanilla JS + inline SVG. Reads /api/bench/results[/name]. */

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const PALETTE = ["#2dd4bf", "#ff9e64", "#d2a8ff", "#58a6ff", "#e3b341", "#f778ba", "#3fb950", "#f85149"];
const SVGNS = "http://www.w3.org/2000/svg";

const METRICS = [
  ["pps", "pps", 0], ["mpps_per_core", "Mpps/core", 3], ["ns_per_pkt", "ns/pkt", 1], ["gbps", "Gbps", 3],
  ["cycles_per_pkt", "cycles/pkt", 1], ["drop_pct", "drop %", 3], ["kernel_drops", "kernel drops", 0],
  ["delta_drops", "delta drops", 0], ["lossless_max_pps", "lossless max pps", 0], ["latency_us", "latency us", 2],
];

const state = { list: [], docs: {}, a: null, b: null, sort: { key: "backend", dir: 1 } };

/* ---------- formatting ---------- */
function isNum(v) { return typeof v === "number" && isFinite(v); }
function fmt(v, dec) {
  if (!isNum(v)) return "—";           // null / missing is never shown as 0
  return v.toLocaleString("en-US", { minimumFractionDigits: 0, maximumFractionDigits: dec });
}
function fmtShort(v) {
  const a = Math.abs(v);
  if (a >= 1e9) return +(v / 1e9).toPrecision(3) + "G";
  if (a >= 1e6) return +(v / 1e6).toPrecision(3) + "M";
  if (a >= 1e3) return +(v / 1e3).toPrecision(3) + "k";
  return +v.toPrecision(3) + "";
}

/* ---------- tooltip ---------- */
const tip = $("bench-tip");
function showTip(ev, text) {
  tip.textContent = text; tip.style.display = "block";
  const w = tip.offsetWidth, h = tip.offsetHeight;
  let x = ev.clientX + 14, y = ev.clientY + 14;
  if (x + w > innerWidth - 4) x = ev.clientX - w - 14;
  if (y + h > innerHeight - 4) y = ev.clientY - h - 14;
  tip.style.left = x + "px"; tip.style.top = y + "px";
}
function hideTip() { tip.style.display = "none"; }

/* ---------- SVG helpers ---------- */
function el(tag, attrs, parent, text) {
  const e = document.createElementNS(SVGNS, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  if (text != null) e.textContent = text;
  if (parent) parent.appendChild(e);
  return e;
}
function hover(node, text) {
  node.addEventListener("mousemove", (ev) => showTip(ev, text));
  node.addEventListener("mouseleave", hideTip);
}
function niceMax(v) {
  if (!(v > 0)) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v))), f = v / p;
  return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p;
}
const W = 640, H = 330, M = { l: 62, r: 14, t: 12, b: 62 };

function frame(host, ymax, ylabel) {
  host.innerHTML = "";
  const svg = el("svg", { viewBox: `0 0 ${W} ${H}` }, host);
  const ph = H - M.t - M.b;
  const yS = (v) => M.t + ph - (v / ymax) * ph;
  for (let i = 0; i <= 5; i++) {
    const v = ymax * i / 5, y = yS(v);
    el("line", { x1: M.l, x2: W - M.r, y1: y, y2: y, class: "gl" }, svg);
    el("text", { x: M.l - 6, y: y + 4, "text-anchor": "end" }, svg, fmtShort(v));
  }
  el("line", { x1: M.l, x2: M.l, y1: M.t, y2: H - M.b, class: "axis" }, svg);
  el("line", { x1: M.l, x2: W - M.r, y1: H - M.b, y2: H - M.b, class: "axis" }, svg);
  const yl = el("text", { x: 12, y: M.t + ph / 2, "text-anchor": "middle", transform: `rotate(-90 12 ${M.t + ph / 2})` }, svg, ylabel);
  return { svg, yS, ph };
}
function noData(host, msg) { host.innerHTML = `<div class="nodata">${esc(msg)}</div>`; }
function legend(id, items) {
  $(id).innerHTML = items.map((i) =>
    `<span><i style="background:${i.color};${i.dash ? "opacity:.55" : ""}"></i>${esc(i.name)}${i.dash ? " (dashed)" : ""}</span>`).join("");
}

/* ---------- data helpers ---------- */
function mean(vals) {
  const v = vals.filter(isNum);
  return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null;
}
function groupBy(runs, keyFn) {
  const m = new Map();
  for (const r of runs) { const k = keyFn(r); if (!m.has(k)) m.set(k, []); m.get(k).push(r); }
  return m;
}
const metric = (r, k) => (r.metrics ? r.metrics[k] : null);
function colorFor(i) { return PALETTE[i % PALETTE.length]; }

// flows used for the filter: per-worker count when the run records it (pipeline: weak scaling), else total flows
const flowKey = (r) => String((r.params && isNum(r.params.flows_per_worker)) ? r.params.flows_per_worker : r.flows);
const flowsPerWorker = (docs) => docs.some((d) => d && (d.runs || []).some((r) => r.params && isNum(r.params.flows_per_worker)));

function filtered(doc, allFlows) {
  if (!doc) return [];
  const size = $("f-size").value, flows = $("f-flows").value;
  return (doc.runs || []).filter((r) =>
    (size === "*" || String(r.pkt_size) === size) &&
    (!allFlows || flows === "*" || flowKey(r) === flows));
}

/* ---------- chart (a): grouped bars ---------- */
function chartA() {
  const host = $("c-a");
  const sets = [["A", filtered(state.a, true)], ["B", filtered(state.b, true)]].filter((s) => s[1].length);
  const cats = new Map();   // "backend x w" -> {A: mean, B: mean, nA, nB}
  for (const [tag, runs] of sets) {
    for (const [k, rs] of groupBy(runs, (r) => `${r.backend} x${r.workers}`)) {
      if (!cats.has(k)) cats.set(k, { backend: rs[0].backend, workers: rs[0].workers });
      cats.get(k)[tag] = { v: mean(rs.map((r) => metric(r, "pps"))), n: rs.length };
    }
  }
  const keys = [...cats.keys()].sort((x, y) => {
    const a = cats.get(x), b = cats.get(y);
    return a.backend < b.backend ? -1 : a.backend > b.backend ? 1 : a.workers - b.workers;
  });
  if (!keys.length) return noData(host, "No runs match the filters.");
  const backends = [...new Set(keys.map((k) => cats.get(k).backend))];
  let max = 0;
  keys.forEach((k) => ["A", "B"].forEach((t) => { const c = cats.get(k)[t]; if (c && isNum(c.v)) max = Math.max(max, c.v); }));
  if (max === 0) return noData(host, "pps is null for every matching run.");
  const ymax = niceMax(max), { svg, yS } = frame(host, ymax, "packets / s");
  const pw = W - M.l - M.r, gw = pw / keys.length, nb = sets.length;
  const bw = Math.min(34, (gw * 0.8) / nb);
  keys.forEach((k, gi) => {
    const c = cats.get(k), color = colorFor(backends.indexOf(c.backend));
    const gx = M.l + gi * gw + gw / 2 - (bw * nb) / 2;
    sets.forEach(([tag], si) => {
      const d = c[tag]; if (!d) return;
      const x = gx + si * bw;
      const tipText = `${tag}: ${c.backend}, ${c.workers} worker(s)\npps: ${fmt(d.v, 0)}\nMpps: ${isNum(d.v) ? fmt(d.v / 1e6, 3) : "—"}\n(mean of ${d.n} run${d.n > 1 ? "s" : ""})`;
      if (isNum(d.v)) {
        const r = el("rect", { x, y: yS(d.v), width: bw - 2, height: Math.max(0, yS(0) - yS(d.v)), fill: color, opacity: tag === "B" ? 0.5 : 1, rx: 2 }, svg);
        hover(r, tipText);
      } else {
        const t = el("text", { x: x + bw / 2, y: yS(0) - 4, "text-anchor": "middle" }, svg, "—");
        hover(t, tipText);
      }
    });
    el("text", { x: M.l + gi * gw + gw / 2, y: H - M.b + 14, "text-anchor": "middle" }, svg, "w=" + c.workers);
  });
  // backend labels under their groups
  backends.forEach((b) => {
    const idx = keys.map((k, i) => [k, i]).filter(([k]) => cats.get(k).backend === b).map(([, i]) => i);
    const cx = M.l + ((idx[0] + idx[idx.length - 1] + 1) / 2) * gw;
    el("text", { x: cx, y: H - M.b + 32, "text-anchor": "middle", style: "fill:var(--txt)" }, svg, b);
  });
  legend("l-a", [...backends.map((b, i) => ({ name: b, color: colorFor(i) })),
    ...(sets.length > 1 ? [{ name: "B = compare file (faded)", color: "#888", dash: false }] : [])]);
}

/* ---------- generic line chart ---------- */
function lineChart(host, legendId, series, opt) {
  const pts = series.flatMap((s) => s.points.filter((p) => isNum(p.y) && (!opt.xlog || p.x > 0)));
  if (!pts.length) { legend(legendId, []); return noData(host, opt.empty || "No data for the current selection."); }
  let xmin = Math.min(...pts.map((p) => p.x)), xmax = Math.max(...pts.map((p) => p.x));
  const ymax = niceMax(Math.max(...pts.map((p) => p.y)) * 1.04), { svg, yS } = frame(host, ymax, opt.ylabel);
  let xS, ticks = [];
  if (opt.xlog) {
    const lo = Math.floor(Math.log10(xmin)), hi = Math.max(Math.ceil(Math.log10(xmax)), lo + 1);
    xS = (v) => M.l + ((Math.log10(v) - lo) / (hi - lo)) * (W - M.l - M.r);
    for (let e = lo; e <= hi; e++) ticks.push(Math.pow(10, e));
  } else {
    const xs = [...new Set(pts.map((p) => p.x))].sort((a, b) => a - b);
    xmin = 0; const top = Math.max(xmax, 1);
    xS = (v) => M.l + 10 + (v / top) * (W - M.l - M.r - 20);
    ticks = xs;
  }
  ticks.forEach((t) => {
    const x = xS(t);
    el("line", { x1: x, x2: x, y1: M.t, y2: H - M.b, class: "gl", opacity: 0.5 }, svg);
    el("text", { x, y: H - M.b + 14, "text-anchor": "middle" }, svg, opt.xlog ? fmtShort(t) : String(t));
  });
  el("text", { x: M.l + (W - M.l - M.r) / 2, y: H - M.b + 34, "text-anchor": "middle" }, svg, opt.xlabel);
  (opt.ideal || []).forEach((line) => {   // ideal linear scaling reference (per backend, from its first point)
    if (line.length < 2) return;
    const ip = line.map((p) => `${xS(p.x)},${yS(Math.min(p.y, ymax))}`).join(" ");
    el("polyline", { points: ip, fill: "none", stroke: "#e6edf3", "stroke-width": 1.6, "stroke-dasharray": "3 4", opacity: 0.85 }, svg);
    line.forEach((p) => {
      const c = el("circle", { cx: xS(p.x), cy: yS(Math.min(p.y, ymax)), r: 3, fill: "none", stroke: "#e6edf3" }, svg);
      hover(c, `ideal linear\nworkers: ${p.x}\nMpps: ${fmt(p.y, 3)}`);
    });
  });
  series.forEach((s) => {
    const sp = s.points.filter((p) => isNum(p.y) && (!opt.xlog || p.x > 0)).sort((a, b) => a.x - b.x);
    if (!sp.length) return;
    el("polyline", { points: sp.map((p) => `${xS(p.x)},${yS(p.y)}`).join(" "), fill: "none", stroke: s.color,
      "stroke-width": 2, "stroke-dasharray": s.dash ? "6 4" : "", opacity: s.dash ? 0.8 : 1 }, svg);
    sp.forEach((p) => {
      const c = el("circle", { cx: xS(p.x), cy: yS(p.y), r: 4, fill: s.dash ? "var(--panel)" : s.color, stroke: s.color, "stroke-width": 2 }, svg);
      hover(c, `${s.name}\n${opt.xlabel}: ${fmt(p.x, 0)}\n${opt.ylabel}: ${fmt(p.y, opt.dec)}${p.n > 1 ? `\n(mean of ${p.n} runs)` : ""}`);
    });
  });
  legend(legendId, [...series.map((s) => ({ name: s.name, color: s.color, dash: s.dash })),
    ...(opt.ideal && opt.ideal.length ? [{ name: "ideal linear (white dotted)", color: "#e6edf3" }] : [])]);
}

/* ---------- chart (b): ns/pkt vs flows ---------- */
function chartB() {
  const series = [];
  const workers = new Set();
  const sets = [["A", filtered(state.a, false)], ["B", filtered(state.b, false)]];
  sets.forEach(([, runs]) => runs.forEach((r) => workers.add(r.workers)));
  const wl = [...workers].sort((a, b) => a - b);
  for (const [tag, runs] of sets) {
    if (!runs.length) continue;
    const hasB = sets[1][1].length > 0;
    for (const [bw, rs] of groupBy(runs, (r) => r.backend + "\u0000" + r.workers)) {
      const w = rs[0].workers, be = rs[0].backend;
      const pts = [...groupBy(rs, (r) => r.flows)].map(([fl, rr]) => ({ x: Number(fl), y: mean(rr.map((r) => metric(r, "ns_per_pkt"))), n: rr.length }));
      series.push({ name: `${hasB ? tag + ": " : ""}${be} w=${w}`, ckey: `${be} w=${w}`, dash: tag === "B", points: pts });
    }
  }
  const ck = [...new Set(series.map((s) => s.ckey))].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  series.forEach((s) => { s.color = colorFor(ck.indexOf(s.ckey)); });
  lineChart($("c-b"), "l-b", series, { xlog: true, xlabel: "flows (total, log scale)", ylabel: "ns / pkt", dec: 1, empty: "No ns_per_pkt data for the current selection." });
}

/* ---------- chart (c): worker scaling ---------- */
function chartC() {
  const series = [];
  const sets = [["A", filtered(state.a, true)], ["B", filtered(state.b, true)]];
  const hasB = sets[1][1].length > 0;
  let bi = 0; const ideal = [];
  for (const [tag, runs] of sets) {
    for (const [be, rs] of groupBy(runs, (r) => r.backend)) {
      const pts = [...groupBy(rs, (r) => r.workers)].map(([w, rr]) => {
        const v = mean(rr.map((r) => metric(r, "pps")));
        return { x: Number(w), y: isNum(v) ? v / 1e6 : null, n: rr.length };
      }).sort((a, b) => a.x - b.x);
      series.push({ name: `${hasB ? tag + ": " : ""}${be}`, color: colorFor(bi++ % 8), dash: tag === "B", points: pts });
      const base = pts.find((p) => isNum(p.y));
      if (base && tag === "A") ideal.push(pts.map((p) => ({ x: p.x, y: base.y / base.x * p.x })));
    }
  }
  // keep B colours aligned with A backends of the same name
  const names = {};
  series.forEach((s) => { const n = s.name.replace(/^[AB]: /, ""); if (!(n in names)) names[n] = s.color; s.color = names[n]; });
  lineChart($("c-c"), "l-c", series, { xlabel: "workers", ylabel: "Mpps (total)", dec: 3, ideal, empty: "No pps data for the current selection." });
}

/* ---------- table ---------- */
function renderTable() {
  const rows = [];
  [["A", state.a], ["B", state.b]].forEach(([tag, doc]) => filtered(doc, false).forEach((r) => rows.push({ tag, r })));
  const cols = [["file", "file", false]].filter(() => state.b)
    .concat([["backend", "backend", false], ["workers", "workers", true], ["pkt_size", "pkt size", false], ["flows", "flows", true]],
      METRICS.map(([k, l]) => ["m:" + k, l, true]));
  const val = (x, k) => k === "file" ? x.tag : k.startsWith("m:") ? metric(x.r, k.slice(2)) : x.r[k];
  const { key, dir } = state.sort;
  rows.sort((p, q) => {
    const a = val(p, key), b = val(q, key);
    const an = a == null, bn = b == null;
    if (an || bn) return an === bn ? 0 : an ? 1 : -1;   // nulls last regardless of direction
    const c = (typeof a === "number" && typeof b === "number") ? a - b : String(a).localeCompare(String(b), undefined, { numeric: true });
    return c * dir;
  });
  const t = $("runs");
  t.tHead.innerHTML = "<tr>" + cols.map(([k, l, num]) =>
    `<th data-k="${esc(k)}" class="${num ? "num" : ""}">${esc(l)}${state.sort.key === k ? (dir > 0 ? " ▲" : " ▼") : ""}</th>`).join("") + "</tr>";
  t.tHead.querySelectorAll("th").forEach((th) => th.addEventListener("click", () => {
    const k = th.dataset.k;
    state.sort = { key: k, dir: state.sort.key === k ? -state.sort.dir : 1 };
    renderTable();
  }));
  t.tBodies[0].innerHTML = rows.map((x) => "<tr>" + cols.map(([k, l, num]) => {
    const v = val(x, k);
    if (k.startsWith("m:")) {
      const dec = METRICS.find((m) => "m:" + m[0] === k)[2];
      return isNum(v) ? `<td class="num">${fmt(v, dec)}</td>` : `<td class="num null">—</td>`;
    }
    return `<td class="${num ? "num" : ""}">${v == null ? '<span class="null">—</span>' : esc(v)}</td>`;
  }).join("") + "</tr>").join("");
  $("runcount").textContent = `(${rows.length})`;
}

/* ---------- info header ---------- */
function infoFor(tag, name, doc) {
  if (!doc) return "";
  const h = doc.host || {};
  const kv = (k, v) => `<span>${esc(k)}: <b>${v == null || v === "" ? "—" : esc(v)}</b></span>`;
  return `<div style="width:100%"><b style="color:var(--accent)">${tag}</b> ${esc(name)} ` +
    kv("label", doc.label) + " " + kv("mode", doc.mode) + " " + kv("created", doc.created) + " " +
    kv("git", (doc.git_sha || "—") + (doc.git_dirty ? " (dirty)" : "")) + " " +
    kv("cpu", h.cpu) + " " + kv("threads", h.threads) + " " + kv("kernel", h.kernel) + " " + kv("L3", h.l3) +
    " " + kv("runs", (doc.runs || []).length) + "</div>";
}

/* ---------- orchestration ---------- */
function opts(sel, items, keep) {
  const prev = keep ? sel.value : null;
  sel.innerHTML = items.map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join("");
  if (prev != null && items.some(([v]) => v === prev)) sel.value = prev;
}
function distinct(docs, field) {
  const s = new Set();
  docs.filter(Boolean).forEach((d) => (d.runs || []).forEach((r) => s.add(String(r[field]))));
  return [...s].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
}
function fileLabel(f) { return `${f.created || "?"} · ${f.mode || "?"} · ${f.label || f.name}`; }

function renderAll() {
  const docs = [state.a, state.b];
  opts($("f-size"), [["*", "all"], ...distinct(docs, "pkt_size").map((v) => [v, v])], true);
  const fl = new Set(); docs.forEach((d) => d && (d.runs || []).forEach((r) => fl.add(flowKey(r))));
  const fls = [...fl].sort((a, b) => a - b);
  const had = $("f-flows").options.length > 0;
  opts($("f-flows"), [...fls.map((v) => [v, Number(v).toLocaleString("en-US")]), ["*", "all (mean over flows)"]], true);
  if (!had && fls.length) $("f-flows").value = fls[0];   // default: smallest concrete flows value
  $("f-flows-lbl").textContent = flowsPerWorker(docs) ? "Flows per worker (charts a, c)" : "Flows (charts a, c)";
  $("info").innerHTML = infoFor("A", $("f-a").value, state.a) + infoFor("B", $("f-b").value, state.b);
  const fx = [state.a, state.b].some((d) => d && /fixture/i.test(d.label || ""));
  $("fixture").classList.toggle("hidden", !fx);
  chartA(); chartB(); chartC(); renderTable();
}

async function getDoc(name) {
  if (!name) return null;
  if (!state.docs[name]) {
    const r = await fetch("/api/bench/results/" + encodeURIComponent(name));
    if (!r.ok) throw new Error(name + ": HTTP " + r.status);
    state.docs[name] = await r.json();
  }
  return state.docs[name];
}
async function pick() {
  try {
    state.a = await getDoc($("f-a").value);
    state.b = await getDoc($("f-b").value);
  } catch (e) { $("info").textContent = "Failed to load: " + e.message; return; }
  renderAll();
}
function fillFileSelects() {
  const mode = $("f-mode").value;
  const files = state.list.filter((f) => mode === "*" || f.mode === mode);
  opts($("f-a"), files.map((f) => [f.name, fileLabel(f)]), true);
  opts($("f-b"), [["", "(none)"], ...files.map((f) => [f.name, fileLabel(f)])], true);
}

async function init() {
  let list = [];
  try {
    const r = await fetch("/api/bench/results");
    list = r.ok ? await r.json() : [];
  } catch (e) { list = []; }
  state.list = list;
  if (!list.length) { $("empty").classList.remove("hidden"); return; }
  $("content").classList.remove("hidden");
  const modes = [...new Set(list.map((f) => f.mode).filter(Boolean))];
  opts($("f-mode"), [["*", "all modes"], ...modes.map((m) => [m, m])]);
  fillFileSelects();
  $("f-mode").addEventListener("change", () => { fillFileSelects(); pick(); });
  ["f-a", "f-b"].forEach((id) => $(id).addEventListener("change", pick));
  ["f-size", "f-flows"].forEach((id) => $(id).addEventListener("change", renderAll));
  const q = new URLSearchParams(location.search);   // ?a=<file>&b=<file> preselects files
  if (q.get("a") && state.list.some((f) => f.name === q.get("a"))) $("f-a").value = q.get("a");
  if (q.get("b") && state.list.some((f) => f.name === q.get("b"))) $("f-b").value = q.get("b");
  pick();
}
init();
