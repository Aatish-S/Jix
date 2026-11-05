"""map.html: one offline file. A tree on the left, a dependency graph of the current folder in the middle
(click a folder to open it), and the details of whatever is selected on the right."""
import html
import json

TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root{color-scheme:light dark;--bg:#f7f7f9;--panel:#fff;--ink:#1d1f27;--dim:#656b7a;--line:#d9dbe3;--accent:#4f46e5;--calls:#0f9d58;
--dir:#b45309;--hover:#eef0ff}
@media (prefers-color-scheme:dark){:root{--bg:#14161c;--panel:#1b1e26;--ink:#e6e8ee;--dim:#9aa1b2;--line:#2e3340;
--accent:#8b8bff;--calls:#4cc38a;--dir:#f0a35e;--hover:#262a38}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,Segoe UI,sans-serif;height:100vh;display:flex;flex-direction:column}
header{display:flex;gap:16px;align-items:center;padding:8px 16px;background:var(--panel);border-bottom:1px solid var(--line)}
header b{font-size:15px}
#crumbs{flex:1;color:var(--dim);overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
#crumbs a{color:var(--accent);text-decoration:none}
#q{width:260px;padding:6px 10px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink)}
main{flex:1;display:grid;grid-template-columns:300px 1fr 360px;min-height:0}
aside{background:var(--panel);overflow:auto;padding:8px}
#tree{border-right:1px solid var(--line)}#info{border-left:1px solid var(--line);padding:12px 16px}
section{position:relative;min-width:0}
svg{width:100%;height:100%;display:block;cursor:grab}
ul{list-style:none;margin:0;padding-left:14px}#tree>ul{padding-left:0}
li>div{display:flex;gap:4px;padding:1px 4px;border-radius:4px;cursor:pointer;white-space:nowrap}
li>div:hover,li>div.sel{background:var(--hover)}
.tw{width:12px;color:var(--dim);flex:none}.nm{overflow:hidden;text-overflow:ellipsis}
.k{color:var(--dim);font-size:11px;margin-left:auto;padding-left:8px}
a[data-id]{color:var(--accent);text-decoration:none;cursor:pointer}a[data-id]:hover{text-decoration:underline}
h3{margin:14px 0 4px;font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--dim)}
.path{color:var(--dim);word-break:break-all}.sig{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}
.badge{font-size:10px;border:1px solid var(--line);border-radius:8px;padding:0 5px;color:var(--dim)}
.rows div{padding:1px 0}
#legend{position:absolute;left:10px;bottom:8px;color:var(--dim);font-size:12px;background:var(--panel);
border:1px solid var(--line);border-radius:6px;padding:4px 8px}
#legend i{display:inline-block;width:10px;height:10px;border-radius:50%;margin:0 4px 0 8px;vertical-align:-1px}
#note{position:absolute;left:12px;right:12px;top:8px;text-align:right;color:var(--dim);font-size:12px;pointer-events:none}
.lab{font-size:11px;fill:var(--ink);pointer-events:none;paint-order:stroke;stroke:var(--bg);stroke-width:3px}
.lab.hid{display:none}svg.zoomed .lab.hid,.lab.show{display:inline}
.sm{color:var(--calls);font-size:8px;align-self:center}.warn{color:#d97706;font-weight:700;font-size:11px}
#legend label{margin-left:10px;cursor:pointer;white-space:nowrap}#legend input{vertical-align:-2px;margin-right:3px}
#fit{margin-left:10px;border:1px solid var(--line);background:var(--bg);color:var(--ink);border-radius:4px;padding:0 8px;cursor:pointer}
@media (max-width:900px){
  body{display:block;height:auto;min-height:100vh}
  main{display:block}
  header{flex-wrap:wrap;gap:6px 12px}#crumbs{flex-basis:100%;order:3;white-space:normal}#q{order:2;width:100%}
  #tree{max-height:28vh;border-right:0;border-bottom:1px solid var(--line)}
  section{display:flex;flex-direction:column;height:58vh;min-height:300px}svg{flex:1;min-height:0}
  #legend{position:static;border-radius:0;border-width:1px 0 0;font-size:11px}#note{top:4px}
  #info{max-height:none;border-left:0;border-top:1px solid var(--line)}
}
</style>
</head>
<body>
<header><b id="title"></b><div id="crumbs"></div><input id="q" type="search" placeholder="Search files and symbols"></header>
<main><aside id="tree"></aside>
<section><svg id="svg"></svg><div id="note"></div>
<div id="legend"><span>Click a folder to open it</span><i style="background:#3776ab"></i>python<i style="background:#3178c6"></i>typescript<i style="background:#e0b400"></i>javascript<i style="background:#6b7280"></i>c / other<label><input type="checkbox" id="f-imports" checked><span style="color:var(--accent)">&#9472;</span> imports</label><label><input type="checkbox" id="f-calls" checked><span style="color:var(--calls)">&#9472;</span> calls</label><button id="fit" title="Fit the graph to the view (or double-click it)">Fit</button></div></section>
<aside id="info"></aside></main>
<script id="graph" type="application/json">__GRAPH__</script>
<script>
"use strict";
const G = JSON.parse(document.getElementById('graph').textContent);
const N = G.nodes;
const $ = id => document.getElementById(id);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const LANG = {python:'#3776ab', typescript:'#3178c6', javascript:'#e0b400', c:'#6b7280', markdown:'#9ca3af', config:'#9ca3af', binary:'#8b5cf6'};
const rank = n => n.kind === 'dir' ? 0 : n.kind === 'file' ? 1 : 2;
const kids = {}, out = {}, inn = {};
for (const id in N) { const p = N[id].parent; if (p) (kids[p] = kids[p] || []).push(id); }
for (const k in kids) kids[k].sort((a, b) => rank(N[a]) - rank(N[b]) || (N[a].line || 0) - (N[b].line || 0) || N[a].name.localeCompare(N[b].name));
for (const e of G.edges) { (out[e.s] = out[e.s] || []).push(e); (inn[e.d] = inn[e.d] || []).push(e); }
const loc = {};
function locOf(id) { if (loc[id] != null) return loc[id]; const n = N[id]; let t = n.kind === 'file' ? n.loc : 0;
  if (n.kind === 'dir') for (const c of kids[id] || []) t += locOf(c); return loc[id] = t; }
const label = id => N[id] ? (N[id].kind === 'dir' ? N[id].path + '/' : N[id].kind === 'file' ? N[id].path : N[id].path + ' :: ' + N[id].name) : id;
const lk = id => '<a data-id="' + esc(id) + '">' + esc(label(id)) + '</a>';

$('title').textContent = G.repo + ' · ' + G.stats.files + ' files · ' + G.stats.symbols + ' symbols';

// ---- tree --------------------------------------------------------------------------------------------
const openSet = new Set(['d:.']);
let selected = null;
function treeNode(id) {
  const n = N[id], li = document.createElement('li'), row = document.createElement('div');
  const expandable = (kids[id] || []).length > 0;
  row.innerHTML = '<span class="tw">' + (expandable ? (openSet.has(id) ? '▾' : '▸') : '') + '</span><span class="nm">' + esc(n.name) +
    (n.kind === 'dir' ? '/' : '') + '</span>' + (n.summary ? '<span class="sm" title="has a model-written summary">&#9679;</span>' : '') +
    ((n.summary_flags && n.summary_flags.length) ? '<span class="warn" title="summary is ' + esc(n.summary_flags.join(' and ')) + '">!</span>' : '') + '<span class="k">' + (n.kind === 'dir' ? '' : n.kind === 'file' ? n.loc : n.kind) + '</span>';
  if (id === selected) row.classList.add('sel');
  row.onclick = ev => { if (ev.target.classList.contains('tw') && expandable) { toggle(id); } else select(id); };
  li.appendChild(row);
  if (expandable && openSet.has(id)) { const ul = document.createElement('ul'); for (const c of kids[id]) ul.appendChild(treeNode(c)); li.appendChild(ul); }
  return li;
}
function toggle(id) { openSet.has(id) ? openSet.delete(id) : openSet.add(id); drawTree(); }
function drawTree() { const ul = document.createElement('ul'); ul.appendChild(treeNode('d:.')); $('tree').replaceChildren(ul);
  const s = $('tree').querySelector('.sel'); if (s) s.scrollIntoView({block: 'nearest'}); }
function reveal(id) { let p = N[id] && N[id].parent; while (p) { openSet.add(p); p = N[p].parent; } }

// ---- graph view --------------------------------------------------------------------------------------
let currentDir = 'd:.', vb = null, shown = [], fitVB = null, baseW = 1, showImports = true, showCalls = true;
function childOf(dirPath, filePath) {
  let rel = filePath;
  if (dirPath !== '.') { if (!filePath.startsWith(dirPath + '/')) return null; rel = filePath.slice(dirPath.length + 1); }
  const i = rel.indexOf('/'), base = dirPath === '.' ? '' : dirPath + '/';
  return i < 0 ? 'f:' + base + rel : 'd:' + base + rel.slice(0, i);
}
function view(dirId) {
  currentDir = dirId;
  const dir = N[dirId];
  let children = (kids[dirId] || []).filter(c => N[c].kind === 'dir' || N[c].kind === 'file');
  let note = '';
  if (children.length > 120) { children = children.sort((a, b) => locOf(b) - locOf(a)).slice(0, 120); note = 'showing the 120 largest of ' + kids[dirId].length + ' (rebuild with --exclude to hide vendored code)'; }
  const set = new Set(children), agg = {};
  for (const e of G.edges) {
    if (e.k === 'calls' && (e.c === 'guess' || !showCalls)) continue;
    if (e.k === 'imports' && !showImports) continue;
    const a = childOf(dir.path, N[e.s].path), b = childOf(dir.path, N[e.d].path);
    if (!a || !b || a === b || !set.has(a) || !set.has(b)) continue;
    const key = a + '\t' + b, o = agg[key] = agg[key] || {s: a, d: b, imports: 0, calls: 0};
    if (e.k === 'imports') o.imports += 1; else if (e.k === 'calls') o.calls += Math.min(e.n, 3);
  }
  shown = children.map(id => ({id, r: Math.max(6, Math.min(34, 5 + Math.sqrt(locOf(id)) * 0.55))}));
  const links = Object.values(agg);
  layout(shown, links);
  draw(links);
  $('note').textContent = note || (children.length ? '' : 'empty folder');
  const parts = dir.path === '.' ? [] : dir.path.split('/');
  let h = '<a data-id="d:.">' + esc(G.repo) + '</a>', acc = '';
  for (const p of parts) { acc += (acc ? '/' : '') + p; h += ' / <a data-id="d:' + esc(acc) + '">' + esc(p) + '</a>'; }
  $('crumbs').innerHTML = h;
}
function layout(nodes, links) {
  const n = nodes.length; if (!n) return;
  const deg = new Set(); for (const l of links) { deg.add(l.s); deg.add(l.d); }
  const conn = nodes.filter(d => deg.has(d.id)), iso = nodes.filter(d => !deg.has(d.id));
  const m = conn.length;
  if (m) {
    const idx = new Map(conn.map((d, i) => [d.id, i])), k = 70 + 5 * Math.sqrt(m), maxR = 140 + m * 16, R = Math.min(maxR, m * 10 + 40);
    conn.forEach((d, i) => { const a = 2 * Math.PI * i / m; d.x = Math.cos(a) * R; d.y = Math.sin(a) * R; });
    const E = links.map(l => [idx.get(l.s), idx.get(l.d), 1 + Math.log2(1 + l.imports + l.calls)]);
    const iters = m > 150 ? 120 : 260;
    for (let it = 0; it < iters; it++) {
      const t = (k * 0.5) * (1 - it / iters) + 0.5, dx = new Float64Array(m), dy = new Float64Array(m);
      for (let i = 0; i < m; i++) for (let j = i + 1; j < m; j++) {
        const x = conn[i].x - conn[j].x, y = conn[i].y - conn[j].y, d2 = x * x + y * y + 0.01, d = Math.sqrt(d2);
        const sep = conn[i].r + conn[j].r + 16, f = (k * k) / d2 + (d < sep ? (sep - d) * 0.6 / d : 0);
        dx[i] += x * f; dy[i] += y * f; dx[j] -= x * f; dy[j] -= y * f;
      }
      for (const [a, b, w] of E) {
        const x = conn[a].x - conn[b].x, y = conn[a].y - conn[b].y, d = Math.sqrt(x * x + y * y) + 0.01, f = (d / k) * w * 0.9;
        dx[a] -= x * f; dy[a] -= y * f; dx[b] += x * f; dy[b] += y * f;
      }
      for (let i = 0; i < m; i++) {
        dx[i] -= conn[i].x * 0.08; dy[i] -= conn[i].y * 0.08;
        const mag = Math.sqrt(dx[i] * dx[i] + dy[i] * dy[i]) + 0.01, s = Math.min(mag, t) / mag;
        conn[i].x += dx[i] * s; conn[i].y += dy[i] * s;
        const r = Math.sqrt(conn[i].x * conn[i].x + conn[i].y * conn[i].y);
        if (r > maxR) { conn[i].x *= maxR / r; conn[i].y *= maxR / r; }
      }
    }
  }
  if (iso.length) {
    iso.sort((a, b) => locOf(b.id) - locOf(a.id));
    let top = -1e9, left = 1e9, right = -1e9;
    for (const d of conn) { top = Math.max(top, d.y + d.r); left = Math.min(left, d.x - d.r); right = Math.max(right, d.x + d.r); }
    const cols = Math.max(2, Math.min(8, Math.ceil(Math.sqrt(iso.length * 1.4)))), cw = 96, rh = 74;
    const width = (cols - 1) * cw, cx = m ? (left + right) / 2 : 0, y0 = m ? top + 90 : 0;
    iso.forEach((d, i) => { d.x = cx - width / 2 + (i % cols) * cw; d.y = y0 + Math.floor(i / cols) * rh; });
  }
}
function draw(links) {
  const svg = $('svg'), ns = 'http://www.w3.org/2000/svg';
  svg.replaceChildren();
  const defs = document.createElementNS(ns, 'defs');
  defs.innerHTML = '<marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="context-stroke"/></marker>';
  svg.appendChild(defs);
  const pos = new Map(shown.map(d => [d.id, d]));
  let minx = 1e9, miny = 1e9, maxx = -1e9, maxy = -1e9;
  for (const d of shown) { minx = Math.min(minx, d.x - d.r); maxx = Math.max(maxx, d.x + d.r); miny = Math.min(miny, d.y - d.r); maxy = Math.max(maxy, d.y + d.r + 14); }
  if (!shown.length) { minx = miny = 0; maxx = maxy = 100; }
  const pad = 50; vb = [minx - pad, miny - pad, (maxx - minx) + 2 * pad, (maxy - miny) + 2 * pad]; fitVB = vb.slice(); baseW = vb[2];
  svg.classList.remove('zoomed'); setVB();
  const many = shown.length > 30, big = new Set(shown.slice().sort((a, b) => b.r - a.r).slice(0, 24).map(d => d.id)), labels = new Map();
  const nbrs = new Map(); for (const l of links) { (nbrs.get(l.s) || nbrs.set(l.s, new Set()).get(l.s)).add(l.d); (nbrs.get(l.d) || nbrs.set(l.d, new Set()).get(l.d)).add(l.s); }
  const g = document.createElementNS(ns, 'g'); svg.appendChild(g);
  const edgeEls = [];
  for (const l of links) {
    const a = pos.get(l.s), b = pos.get(l.d); let x = b.x - a.x, y = b.y - a.y; const d = Math.sqrt(x * x + y * y) || 1; x /= d; y /= d;
    for (const [kind, w, col, off] of [['imports', l.imports, 'var(--accent)', 0], ['calls', l.calls, 'var(--calls)', 4]]) {
      if (!w) continue;
      const ln = document.createElementNS(ns, 'line');
      ln.setAttribute('x1', a.x + x * a.r - y * off); ln.setAttribute('y1', a.y + y * a.r + x * off);
      ln.setAttribute('x2', b.x - x * (b.r + 6) - y * off); ln.setAttribute('y2', b.y - y * (b.r + 6) + x * off);
      ln.setAttribute('stroke', col); ln.setAttribute('stroke-width', 1 + Math.min(4, Math.log2(1 + w))); ln.setAttribute('opacity', '.5');
      ln.setAttribute('marker-end', 'url(#ah)');
      const tip = document.createElementNS(ns, 'title'); tip.textContent = label(l.s) + ' → ' + label(l.d) + ': ' + w + ' ' + kind; ln.appendChild(tip);
      g.appendChild(ln); edgeEls.push([ln, l.s, l.d]);
    }
  }
  for (const d of shown) {
    const n = N[d.id], grp = document.createElementNS(ns, 'g'); grp.style.cursor = 'pointer';
    const c = document.createElementNS(ns, 'circle'); c.setAttribute('cx', d.x); c.setAttribute('cy', d.y); c.setAttribute('r', d.r);
    if (n.kind === 'dir') { c.setAttribute('fill', 'none'); c.setAttribute('stroke', 'var(--dir)'); c.setAttribute('stroke-width', 2.5); c.setAttribute('stroke-dasharray', '5 3'); }
    else { c.setAttribute('fill', LANG[n.lang] || '#6b7280'); c.setAttribute('stroke', d.id === selected ? 'var(--ink)' : 'none'); c.setAttribute('stroke-width', 2.5); }
    const t = document.createElementNS(ns, 'text'); t.setAttribute('x', d.x); t.setAttribute('y', d.y + d.r + 12); t.setAttribute('text-anchor', 'middle'); t.setAttribute('class', 'lab' + (many && !big.has(d.id) && d.id !== selected ? ' hid' : '')); labels.set(d.id, t);
    t.textContent = n.name + (n.kind === 'dir' ? '/' : '');
    const tip = document.createElementNS(ns, 'title'); tip.textContent = label(d.id) + (n.kind === 'file' ? ' · ' + n.loc + ' lines' : ' · ' + locOf(d.id) + ' lines') + (n.summary ? '\n' + n.summary : ''); grp.appendChild(tip);
    grp.appendChild(c); grp.appendChild(t);
    grp.onclick = ev => { ev.stopPropagation(); select(d.id); };
    grp.onmouseenter = () => { edgeEls.forEach(([ln, s, e]) => ln.setAttribute('opacity', s === d.id || e === d.id ? '1' : '.08'));
      [d.id, ...(nbrs.get(d.id) || [])].forEach(id => labels.has(id) && labels.get(id).classList.add('show')); };
    grp.onmouseleave = () => { edgeEls.forEach(([ln]) => ln.setAttribute('opacity', '.5')); labels.forEach(t => t.classList.remove('show')); };
    g.appendChild(grp);
  }
}
function setVB() { $('svg').setAttribute('viewBox', vb.join(' ')); }
function fit() { if (!fitVB) return; vb = fitVB.slice(); setVB(); $('svg').classList.remove('zoomed'); }
$('fit').onclick = fit;
$('f-imports').onchange = ev => { showImports = ev.target.checked; view(currentDir); };
$('f-calls').onchange = ev => { showCalls = ev.target.checked; view(currentDir); };
(function pan() {
  const svg = $('svg'); let drag = null;
  svg.addEventListener('wheel', ev => { ev.preventDefault(); const r = svg.getBoundingClientRect(), f = ev.deltaY > 0 ? 1.15 : 1 / 1.15;
    const mx = vb[0] + (ev.clientX - r.left) / r.width * vb[2], my = vb[1] + (ev.clientY - r.top) / r.height * vb[3];
    vb = [mx - (mx - vb[0]) * f, my - (my - vb[1]) * f, vb[2] * f, vb[3] * f]; setVB(); svg.classList.toggle('zoomed', baseW / vb[2] > 2.2); }, {passive: false});
  svg.addEventListener('dblclick', ev => { if (!ev.target.closest('g[style]')) fit(); });
  svg.addEventListener('pointerdown', ev => { drag = {x: ev.clientX, y: ev.clientY, vb: vb.slice()}; svg.style.cursor = 'grabbing'; });
  window.addEventListener('pointerup', () => { drag = null; svg.style.cursor = 'grab'; });
  window.addEventListener('pointermove', ev => { if (!drag) return; const r = svg.getBoundingClientRect();
    vb = [drag.vb[0] - (ev.clientX - drag.x) / r.width * drag.vb[2], drag.vb[1] - (ev.clientY - drag.y) / r.height * drag.vb[3], drag.vb[2], drag.vb[3]]; setVB(); });
})();

// ---- details -----------------------------------------------------------------------------------------
function edgesHtml(list, pick, empty) {
  if (!list || !list.length) return '<div class="path">' + empty + '</div>';
  return '<div class="rows">' + list.slice(0, 60).map(e => '<div>' + lk(pick(e)) + (e.k === 'calls' ? ' <span class="badge">' + e.c + (e.n > 1 ? ' ×' + e.n : '') + '</span>' : '') + '</div>').join('') +
    (list.length > 60 ? '<div class="path">... ' + (list.length - 60) + ' more</div>' : '') + '</div>';
}
function info(id) {
  const n = N[id]; let h = '<div><b>' + esc(n.name) + '</b> <span class="badge">' + esc(n.kind) + '</span></div><div class="path">' + esc(n.path) +
    (n.addr ? ' · ' + n.addr + (n.size ? ', ' + n.size + ' bytes' : '') : (n.line ? ':' + n.line + (n.end > n.line ? '-' + n.end : '') : '')) + '</div>';
  if (n.sig) h += '<div class="sig">' + esc(n.name + n.sig) + '</div>';
  if (n.doc) h += '<p>' + esc(n.doc) + '</p>';
  if (n.role) h += '<div>role: <b>' + esc(n.role) + '</b></div>';
  if (n.summary) h += '<h3>Summary' + (n.summary_model ? ' (by ' + esc(n.summary_model) + ')' : '') + '</h3><p>' + esc(n.summary) + '</p>' +
    (n.summary_flags || []).map(f => '<span class="badge" title="' + (f === 'stale' ? 'the code changed after this was written' : 'names something that was not in what the model was shown') + '">' + esc(f) + '</span> ').join('');
  if (n.kind === 'dir') {
    const files = (kids[id] || []).filter(c => N[c].kind === 'file').length, dirs = (kids[id] || []).filter(c => N[c].kind === 'dir').length;
    h += '<div>' + dirs + ' folders, ' + files + ' files here, ' + locOf(id) + ' lines in total</div>';
  } else if (n.kind === 'file') {
    h += '<div>' + esc(n.lang) + ', ' + n.loc + ' lines' + (n.imported_by ? ', imported by ' + n.imported_by : '') + '</div>';
    if (n.error) h += '<div class="path">parse problem: ' + esc(n.error) + '</div>';
    const syms = kids[id] || [];
    if (syms.length) h += '<h3>Symbols (' + syms.length + ')</h3><div class="rows">' + syms.map(s => '<div>' + lk(s) + ' <span class="badge">' + N[s].kind + '</span></div>').join('') + '</div>';
    h += '<h3>Imports</h3>' + edgesHtml((out[id] || []).filter(e => e.k === 'imports'), e => e.d, 'none inside the repo');
    h += '<h3>Imported by</h3>' + edgesHtml((inn[id] || []).filter(e => e.k === 'imports'), e => e.s, 'nothing in the repo');
    const ex = G.externals[n.path]; if (ex && ex.length) h += '<h3>Third-party</h3><div class="path">' + ex.map(esc).join(', ') + '</div>';
  } else {
    h += '<h3>Calls</h3>' + edgesHtml((out[id] || []).filter(e => e.k === 'calls'), e => e.d, 'no resolved calls');
    h += '<h3>Called by</h3>' + edgesHtml((inn[id] || []).filter(e => e.k === 'calls'), e => e.s, 'no resolved callers');
    const inh = (out[id] || []).filter(e => e.k === 'inherits'), sub = (inn[id] || []).filter(e => e.k === 'inherits');
    if (inh.length) h += '<h3>Inherits from</h3>' + edgesHtml(inh, e => e.d, '');
    if (sub.length) h += '<h3>Subclasses</h3>' + edgesHtml(sub, e => e.s, '');
    const inner = kids[id] || []; if (inner.length) h += '<h3>Members</h3><div class="rows">' + inner.map(s => '<div>' + lk(s) + '</div>').join('') + '</div>';
  }
  $('info').innerHTML = h;
}

// ---- selection and search ----------------------------------------------------------------------------
function select(id, quiet) {
  if (!N[id]) return;
  selected = id; reveal(id);
  if (!quiet) { try { location.hash = encodeURIComponent(id); } catch (e) { /* hash links are a convenience */ } }
  const n = N[id], dir = n.kind === 'dir' ? id : ('d:' + (n.path.includes('/') ? n.path.slice(0, n.path.lastIndexOf('/')) : '.'));
  if (n.kind === 'dir') openSet.add(id);
  view(dir); drawTree(); info(id);
}
document.addEventListener('click', ev => { const a = ev.target.closest('a[data-id]'); if (a) { ev.preventDefault(); select(a.dataset.id); } });
let lastHits = [];
$('q').addEventListener('input', ev => {
  const q = ev.target.value.trim().toLowerCase(); if (!q) { lastHits = []; drawTree(); return; }
  const hits = lastHits = Object.values(N).filter(n => n.kind !== 'dir' && (n.name.toLowerCase().includes(q) || n.path.toLowerCase().includes(q))).slice(0, 200);
  $('tree').innerHTML = '<div class="path">' + hits.length + (hits.length === 200 ? '+' : '') + ' matches</div><div class="rows">' +
    hits.map(n => '<div>' + lk(n.id) + ' <span class="badge">' + n.kind + '</span></div>').join('') + '</div>';
});
$('q').addEventListener('keydown', ev => { if (ev.key === 'Enter' && lastHits.length) select(lastHits[0].id); });
document.addEventListener('keydown', ev => {
  if (ev.key === '/' && document.activeElement !== $('q')) { ev.preventDefault(); $('q').focus(); }
  else if (ev.key === 'Escape') { $('q').value = ''; lastHits = []; $('q').blur(); drawTree(); }
});
window.addEventListener('hashchange', () => { const id = decodeURIComponent(location.hash.slice(1)); if (N[id] && id !== selected) select(id, true); });
const startId = decodeURIComponent(location.hash.slice(1));
if (N[startId]) select(startId, true); else { reveal('d:.'); drawTree(); view('d:.'); info('d:.'); }
</script>
</body>
</html>
"""


def render_html(graph):
    payload = json.dumps(graph, separators=(",", ":")).replace("</", "<\\/")
    return TEMPLATE.replace("__TITLE__", html.escape(graph["repo"] + " code map")).replace("__GRAPH__", payload)
