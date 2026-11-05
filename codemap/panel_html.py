"""The page the panel serves: one self-contained file, no network, no libraries."""
import json

TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Code map panel</title>
<style>
:root{color-scheme:light dark;--bg:#f5f6f9;--panel:#fff;--ink:#1d1f27;--dim:#656b7a;--line:#d9dbe3;--accent:#4f46e5;
--ok:#0f9d58;--warn:#b45309;--bad:#c62828;--track:#e6e8f0}
@media (prefers-color-scheme:dark){:root{--bg:#14161c;--panel:#1b1e26;--ink:#e6e8ee;--dim:#9aa1b2;--line:#2e3340;
--accent:#8b8bff;--ok:#4cc38a;--warn:#f0a35e;--bad:#ff7b7b;--track:#2a2e3a}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 system-ui,Segoe UI,sans-serif}
header{display:flex;align-items:baseline;gap:14px;padding:12px 20px;background:var(--panel);border-bottom:1px solid var(--line)}
header b{font-size:16px}#modelstatus{color:var(--dim);font-size:12px}
main{display:grid;grid-template-columns:minmax(260px,340px) 1fr;gap:16px;padding:16px 20px;max-width:1280px;margin:0 auto}
@media (max-width:860px){main{grid-template-columns:1fr;padding:12px}}
h2{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--dim);margin:0 0 8px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin-bottom:12px}
.proj{cursor:pointer}.proj.sel{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent)}
.proj b{font-size:15px}.dim{color:var(--dim)}.small{font-size:12px}
.bar{height:8px;background:var(--track);border-radius:4px;overflow:hidden;margin:6px 0 2px}
.bar>i{display:block;height:100%;background:var(--accent);border-radius:4px;transition:width .4s}
label{display:block;font-size:12px;color:var(--dim);margin:10px 0 3px}
input[type=text],input[type=number],select{width:100%;padding:7px 9px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink);font:inherit}
.row{display:flex;gap:10px;flex-wrap:wrap}.row>div{flex:1;min-width:130px}
.checks label{display:inline-flex;align-items:center;gap:5px;margin:4px 14px 4px 0;font-size:13px;color:var(--ink)}
button{padding:7px 14px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink);font:inherit;cursor:pointer}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}button.danger{border-color:var(--bad);color:var(--bad)}
button:disabled{opacity:.45;cursor:not-allowed}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.badge{display:inline-block;font-size:11px;border:1px solid var(--line);border-radius:9px;padding:0 7px;color:var(--dim)}
.badge.ok{color:var(--ok);border-color:var(--ok)}.badge.warn{color:var(--warn);border-color:var(--warn)}.badge.bad{color:var(--bad);border-color:var(--bad)}
.recent{margin:8px 0 0;padding:0;list-style:none;font-size:12.5px}
.recent li{padding:4px 0;border-top:1px solid var(--line)}.recent .k{color:var(--dim);margin-right:6px}
pre{margin:8px 0 0;max-height:160px;overflow:auto;font:12px/1.4 ui-monospace,Consolas,monospace;color:var(--dim);white-space:pre-wrap}
.msg{margin:10px 0 0;padding:8px 10px;border-radius:6px;background:var(--track);font-size:13px}.msg.bad{color:var(--bad)}
</style>
</head>
<body>
<header><b>Code map panel</b><span id="modelstatus">checking the model server...</span></header>
<main>
<div>
  <h2>Projects</h2><div id="projects"><div class="dim small">loading...</div></div>
  <h2 style="margin-top:18px">Map a repository</h2>
  <div class="card">
    <label for="repo">Folder to map</label><input type="text" id="repo" placeholder="C:\path\to\a\project">
    <label for="exclude">Skip (comma-separated, optional)</label><input type="text" id="exclude" placeholder="docs/*, *.generated.ts">
    <p style="margin:12px 0 0"><button class="primary" id="build">Build map</button></p>
    <div class="dim small" style="margin-top:6px">Reads the code only; nothing is changed in that folder. Takes seconds.</div>
  </div>
</div>
<div>
  <div id="detail"></div>
  <div id="job"></div>
</div>
</main>
<script>
"use strict";
const TOKEN = __TOKEN__;
const $ = id => document.getElementById(id);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const num = n => Number(n || 0).toLocaleString();
const dur = s => { s = Math.round(s || 0); const h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60); return h ? h + ' h ' + m + ' min' : m ? m + ' min ' + (s % 60) + ' s' : s + ' s'; };
const store = { get(k, d) { try { const v = localStorage.getItem('codemap.' + k); return v == null ? d : v; } catch (e) { return d; } },
                set(k, v) { try { localStorage.setItem('codemap.' + k, v); } catch (e) { /* remembering is a convenience */ } } };
async function api(path, body) {
  const opts = { headers: { 'X-Panel-Token': TOKEN } };
  if (body !== undefined) { opts.method = 'POST'; opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
  const r = await fetch(path, opts), data = await r.json().catch(() => ({ error: 'bad reply' }));
  if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
  return data;
}
let projects = [], selected = store.get('project', ''), models = [], lastJobState = 'idle', planResult = null;

// ---- projects ---------------------------------------------------------------------------------------
async function loadProjects() {
  try { projects = (await api('/api/projects')).projects; } catch (e) { $('projects').innerHTML = '<div class="msg bad">' + esc(e.message) + '</div>'; return; }
  if (!projects.find(p => p.name === selected)) selected = projects.length ? projects[0].name : '';
  drawProjects(); drawDetail();
}
function drawProjects() {
  if (!projects.length) { $('projects').innerHTML = '<div class="card dim small">No maps yet. Map a repository below.</div>'; return; }
  $('projects').innerHTML = projects.map(p => {
    const pct = p.targets ? Math.round(100 * (p.targets - p.to_write) / p.targets) : 0;
    return '<div class="card proj' + (p.name === selected ? ' sel' : '') + '" data-p="' + esc(p.name) + '"><b>' + esc(p.name) + '</b> ' +
      (p.repo_exists ? '' : '<span class="badge bad" title="' + esc(p.repo) + '">folder missing</span>') +
      '<div class="dim small">' + num(p.files) + ' files &middot; ' + num(p.symbols) + ' symbols</div>' +
      '<div class="bar"><i style="width:' + pct + '%"></i></div><div class="small dim">summaries ' + pct + '% up to date' +
      (p.to_write ? ' (' + num(p.to_write) + ' to write)' : '') + '</div>' +
      (p.has_map ? '<div class="small" style="margin-top:6px"><a href="/maps/' + encodeURIComponent(p.name) + '/map.html?t=' + TOKEN + '" target="_blank">open map</a> &middot; <a href="/maps/' + encodeURIComponent(p.name) + '/MAP.md?t=' + TOKEN + '" target="_blank">MAP.md</a></div>' : '') + '</div>';
  }).join('');
}
$('projects').addEventListener('click', ev => { const c = ev.target.closest('[data-p]'); if (c && !ev.target.closest('a')) { selected = c.dataset.p; store.set('project', selected); planResult = null; drawProjects(); drawDetail(); } });

// ---- the summaries form -------------------------------------------------------------------------------
function drawDetail() {
  const p = projects.find(x => x.name === selected);
  if (!p) { $('detail').innerHTML = '<div class="card dim">Pick a project on the left, or map a repository.</div>'; return; }
  const kinds = ['symbols', 'files', 'dirs', 'project'], names = { symbols: 'functions and classes', files: 'files', dirs: 'folders', project: 'project overview' };
  $('detail').innerHTML = '<div class="card"><h2>Summaries for ' + esc(p.name) + '</h2>' +
    '<div class="dim small">' + (p.models.length ? 'written so far by: ' + p.models.map(esc).join(', ') : 'none written yet') + '</div>' +
    '<div class="row"><div style="flex:2"><label for="base">Model server (this machine only)</label><input type="text" id="base" value="' + esc(store.get('base', 'http://127.0.0.1:1234/v1')) + '"></div>' +
    '<div style="flex:0"><label>&nbsp;</label><button id="refresh">Refresh models</button></div></div>' +
    '<label for="model">Model</label><select id="model"></select>' +
    '<div class="row"><div><label for="only">Only this folder or file (optional)</label><input type="text" id="only" value="' + esc(store.get('only', '')) + '" placeholder="apps/backend"></div>' +
    '<div><label for="limit">Stop after (blank = all)</label><input type="number" id="limit" min="1" value="' + esc(store.get('limit', '')) + '" placeholder="e.g. 20 for a test"></div>' +
    '<div><label for="minl">Skip undocumented code shorter than (lines)</label><input type="number" id="minl" min="0" max="200" value="' + esc(store.get('minl', '6')) + '"></div></div>' +
    '<label>What to write</label><div class="checks">' + kinds.map(k => '<label><input type="checkbox" class="kind" value="' + k + '" ' + (store.get('kind.' + k, '1') === '1' ? 'checked' : '') + '>' + names[k] + '</label>').join('') +
    '<label><input type="checkbox" id="force"> rewrite ones already up to date</label></div>' +
    '<div class="row"><div><label for="fmt">Prompt format</label><select id="fmt"><option value="auto">auto (Qwen models: no thinking)</option><option value="chatml">chatml (stops thinking)</option><option value="chat">chat (normal)</option></select></div></div>' +
    '<p style="margin:14px 0 0"><button id="plan">What would be written?</button> <button class="primary" id="start">Start</button> <button class="danger" id="stop" disabled>Stop</button></p>' +
    '<div id="planbox"></div></div>';
  $('fmt').value = store.get('fmt', 'auto');
  drawModels(); drawPlan();
  $('refresh').onclick = () => loadModels(); $('plan').onclick = () => doPlan(); $('start').onclick = () => doStart(); $('stop').onclick = () => api('/api/stop', {}).catch(showError);
  for (const id of ['base', 'only', 'limit', 'minl', 'fmt']) $(id).onchange = () => { store.set(id === 'minl' ? 'minl' : id, $(id).value); planResult = null; drawPlan(); };
  $('model').onchange = () => store.set('model', $('model').value);
  document.querySelectorAll('.kind').forEach(c => c.onchange = () => { store.set('kind.' + c.value, c.checked ? '1' : '0'); planResult = null; drawPlan(); });
  $('force').onchange = () => { planResult = null; drawPlan(); };
  syncButtons();
}
function form() {
  return { project: selected, base_url: $('base').value.trim(), model: $('model').value || 'auto', only: $('only').value.trim(),
           limit: $('limit').value, min_lines: $('minl').value, kinds: [...document.querySelectorAll('.kind')].filter(c => c.checked).map(c => c.value),
           force: $('force').checked, prompt_format: $('fmt').value };
}
function showError(e) { $('planbox').innerHTML = '<div class="msg bad">' + esc(e.message) + '</div>'; }
async function doPlan() {
  try { planResult = await api('/api/plan', form()); drawPlan(); } catch (e) { planResult = null; showError(e); }
}
function drawPlan() {
  const box = $('planbox'); if (!box) return;
  if (!planResult) { box.innerHTML = ''; return; }
  const r = planResult, c = r.counts, label = { symbol: 'functions', class: 'classes', file: 'files', dir: 'folders', project: 'overview' };
  box.innerHTML = '<div class="msg">' + (r.to_write ? '<b>' + num(r.to_write) + '</b> summaries to write (' + Object.keys(c).map(k => num(c[k]) + ' ' + label[k]).join(', ') + '), ' + num(r.up_to_date) +
    ' already up to date. Rough time: <b>' + dur(r.estimate_seconds) + '</b> (based on a 9B model on an RTX 4070 laptop; yours may differ).' : 'Nothing to write: everything in this scope is up to date.') +
    (r.repo_exists ? '' : ' <span class="badge bad">the repository folder is gone, so nothing can be written</span>') + '</div>';
}

// ---- models -----------------------------------------------------------------------------------------
async function loadModels() {
  const base = ($('base') ? $('base').value : store.get('base', 'http://127.0.0.1:1234/v1')).trim();
  try {
    const r = await api('/api/models?base=' + encodeURIComponent(base)); models = r.models;
    $('modelstatus').textContent = r.error ? r.error : 'model server reachable: ' + models.length + ' models' + (models.some(m => m.loaded) ? ', loaded: ' + models.filter(m => m.loaded).map(m => m.id).join(', ') : ', none loaded');
    $('modelstatus').style.color = r.error ? 'var(--bad)' : 'var(--dim)';
  } catch (e) { models = []; $('modelstatus').textContent = e.message; $('modelstatus').style.color = 'var(--bad)'; }
  drawModels();
}
function drawModels() {
  const sel = $('model'); if (!sel) return;
  const keep = store.get('model', ''), loaded = models.find(m => m.loaded);
  sel.innerHTML = '<option value="auto">auto (first the server lists)</option>' + models.map(m => '<option value="' + esc(m.id) + '">' + esc(m.id) + (m.loaded ? '  (loaded)' : '') + '</option>').join('');
  sel.value = models.find(m => m.id === keep) ? keep : (loaded ? loaded.id : 'auto');
}

// ---- actions and the job ----------------------------------------------------------------------------
async function doStart() {
  const f = form(); if (!f.kinds.length) { showError(new Error('Pick at least one thing to write.')); return; }
  if (f.force && !confirm('Rewrite summaries that are already up to date? This repeats work.')) return;
  try { await api('/api/summarize', f); store.set('base', f.base_url); poll(); } catch (e) { showError(e); }
}
$('build').onclick = async () => {
  const repo = $('repo').value.trim(); if (!repo) return;
  try { await api('/api/build', { repo, exclude: $('exclude').value }); poll(); } catch (e) { $('job').innerHTML = '<div class="msg bad">' + esc(e.message) + '</div>'; }
};
function syncButtons(running) {
  const r = running !== undefined ? running : lastJobState === 'running';
  for (const id of ['start', 'plan']) if ($(id)) $(id).disabled = r;
  if ($('stop')) $('stop').disabled = !r; $('build').disabled = r;
}
async function poll() {
  let j; try { j = await api('/api/job'); } catch (e) { return; }
  const running = j.state === 'running';
  if (lastJobState === 'running' && !running) await loadProjects();
  lastJobState = j.state; syncButtons(running); drawJob(j);
}
function drawJob(j) {
  if (j.state === 'idle') { $('job').innerHTML = ''; return; }
  const pct = j.total ? Math.round(100 * j.done / j.total) : (j.state === 'done' ? 100 : 0), state = { running: ['running', ''], done: ['done', 'ok'], stopped: ['stopped', 'warn'], error: ['error', 'bad'] }[j.state];
  let h = '<div class="card"><h2>' + esc(j.label) + ' <span class="badge ' + state[1] + '">' + state[0] + '</span></h2>';
  if (j.type === 'summarize') {
    h += '<div class="bar"><i style="width:' + pct + '%"></i></div><div class="small">' + num(j.done) + ' / ' + num(j.total) + ' &middot; ' + num(j.failed) + ' failed &middot; ' + num(j.unverified) + ' unverified' +
      (j.state === 'running' && j.eta != null ? ' &middot; about ' + dur(j.eta) + ' left' : '') + ' &middot; ' + dur(j.elapsed) + ' elapsed</div>';
    if (j.state === 'running' && j.current) h += '<div class="small dim">now: ' + esc(j.current) + '</div>';
    if (j.recent.length) h += '<ul class="recent">' + j.recent.slice().reverse().map(r => '<li><span class="k">' + esc(r.kind) + ' ' + esc(r.label) + '</span>' + (r.ok ? (r.grounded === false ? '<span class="badge warn">unverified</span> ' : '') + esc(r.text) : '<span class="badge bad">failed</span> ' + esc(r.text)) + ' <span class="dim">' + r.seconds + 's</span></li>').join('') + '</ul>';
  } else if (j.log.length) h += '<pre>' + esc(j.log.join('\n')) + '</pre>';
  if (j.message) h += '<div class="msg ' + (j.state === 'error' ? 'bad' : '') + '">' + esc(j.message) + '</div>';
  $('job').innerHTML = h + '</div>';
}
loadModels().then(loadProjects).then(poll);
setInterval(poll, 1000);
</script>
</body>
</html>
"""


def render_panel(token):
    return TEMPLATE.replace("__TOKEN__", json.dumps(token))
