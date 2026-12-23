/* Intel to Hunt web platform. Vanilla JS, no dependencies, no network calls except
   the static JSON files in ./data. Every value from the data files goes through esc(). */
(() => {
'use strict';

const $ = (s, r = document) => r.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmt = (n) => Number(n).toLocaleString('en-US');
const pct = (n, d = 0) => (n * 100).toFixed(d) + '%';
const D = {};
const TACTIC_NAMES = { 'stealth': 'Stealth', 'defense-impairment': 'Defense Impairment',
  'reconnaissance': 'Reconnaissance', 'resource-development': 'Resource Development', 'initial-access': 'Initial Access',
  'execution': 'Execution', 'persistence': 'Persistence', 'privilege-escalation': 'Privilege Escalation',
  'defense-evasion': 'Defense Evasion', 'credential-access': 'Credential Access', 'discovery': 'Discovery',
  'lateral-movement': 'Lateral Movement', 'collection': 'Collection', 'command-and-control': 'Command and Control',
  'exfiltration': 'Exfiltration', 'impact': 'Impact',
};
const SRC_NAMES = {
  feodo: 'Feodo Tracker', spamhaus_drop: 'Spamhaus DROP', openphish: 'OpenPhish', ipsum: 'IPsum',
  et_compromised: 'ET compromised', blocklist_de: 'blocklist.de',
};
const BAND_COLORS = { critical: '#ff5d6c', high: '#ff9f4a', medium: '#f5d04c', low: '#5fd39b' };

const ICONS = {
  overview: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>',
  iocs: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3"/></svg>',
  actors: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="8" r="4"/><path d="M4 21c1-4 4-6 8-6s7 2 8 6"/></svg>',
  matrix: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="5" height="5"/><rect x="10" y="3" width="5" height="5"/><rect x="17" y="3" width="4" height="5"/><rect x="3" y="10" width="5" height="5"/><rect x="10" y="10" width="5" height="5"/><rect x="17" y="10" width="4" height="5"/><rect x="3" y="17" width="5" height="4"/><rect x="10" y="17" width="5" height="4"/></svg>',
  vulns: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3 3 20h18L12 3z"/><path d="M12 10v4M12 17v.5"/></svg>',
  hunts: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m8 8-5 4 5 4M16 8l5 4-5 4M14 5l-4 14"/></svg>',
  method: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 4h14v16H5z"/><path d="M8 9h8M8 13h8M8 17h5"/></svg>',
};
const NAV = [
  ['overview', 'Overview'], ['iocs', 'Indicators'], ['actors', 'Threat actors'], ['matrix', 'ATT&CK matrix'],
  ['vulns', 'Exploited vulns'], ['hunts', 'Hunt library'], ['method', 'Methodology'],
];

/* ---------- small UI helpers ---------- */

function toast(msg) {
  const t = $('#toast'); t.textContent = msg; t.classList.add('show');
  clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('show'), 1800);
}
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); toast('Copied to clipboard'); }
  catch { const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); toast('Copied to clipboard'); }
}
function download(name, text, type = 'text/plain') {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
const safeUrl = (u) => (/^https?:\/\//i.test(u || '') ? u : '#');
const defang = (v) => v.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
const chipBand = (b) => `<span class="chip ${esc(b)}">${esc(b)}</span>`;
const scoreBar = (s, b) => `<span class="score"><b>${s}</b><span class="t"><i style="width:${s}%;background:${BAND_COLORS[b]}"></i></span></span>`;

function bars(items, { color } = {}) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return `<div class="bars">${items.map((i) => `
    <div class="bar"><span class="name" title="${esc(i.name)}">${i.href ? `<a href="${esc(i.href)}">${esc(i.name)}</a>` : esc(i.name)}</span>
    <span class="track"><span class="fill" style="display:block;width:${(i.value / max) * 100}%;${color ? `background:${color}` : ''}"></span></span>
    <span class="num">${fmt(i.value)}</span></div>`).join('')}</div>`;
}
function donut(segs) {
  const total = segs.reduce((a, s) => a + s.value, 0) || 1;
  const R = 54, C = 2 * Math.PI * R; let off = 0;
  const arcs = segs.map((s) => {
    const len = (s.value / total) * C;
    const el = `<circle cx="70" cy="70" r="${R}" fill="none" stroke="${s.color}" stroke-width="20" stroke-dasharray="${len} ${C - len}" stroke-dashoffset="${-off}" transform="rotate(-90 70 70)"></circle>`;
    off += len; return el;
  }).join('');
  return `<div class="donut"><svg viewBox="0 0 140 140" role="img" aria-label="Distribution chart"><circle cx="70" cy="70" r="${R}" fill="none" stroke="#0d1320" stroke-width="20"/>${arcs}
    <text x="70" y="68" text-anchor="middle" fill="#e6ebf3" font-size="22" font-weight="700">${fmt(total)}</text><text x="70" y="86" text-anchor="middle" fill="#8c9bb3" font-size="10">total</text></svg>
    <div class="legend">${segs.map((s) => `<div><i style="background:${s.color}"></i>${esc(s.label)}<b>${fmt(s.value)}</b></div>`).join('')}</div></div>`;
}
function columns(items) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return `<div class="cols">${items.map((i) => `<div class="col"><span class="v">${fmt(i.value)}</span><div class="b" style="height:${(i.value / max) * 118}px"></div><span class="l">${esc(i.label)}</span></div>`).join('')}</div>`;
}

/* Single pass highlighter so spans never nest inside spans. */
const KQL_KW = 'where|project|summarize|join|extend|let|by|in|has|has_any|has_all|contains|startswith|endswith|and|or|not|matches|regex|kind|inner|on|union|parse|distinct|take|order|sort|top|ago|bin|count|dcount|make_set|sum|stdev|dcount|tostring|in~';
const YL_KW = 'rule|meta|events|match|outcome|condition|over|and|or|not|nocase|in|cidr|count_distinct|any|all';
function highlight(text, lang) {
  const kw = lang === 'yaral' ? YL_KW : KQL_KW;
  const re = new RegExp(`(\\/\\/[^\\n]*)|(&quot;.*?&quot;)|(\\/(?:[^\\/\\n\\\\]|\\\\.)+\\/)|(\\b(?:${kw})\\b)|(\\$[a-z_]+)`, 'gi');
  return esc(text).replace(re, (m, c, s, r, k, v) => {
    if (c) return `<span class="cm">${c}</span>`;
    if (s) return `<span class="st">${s}</span>`;
    if (r && lang === 'yaral') return `<span class="st">${r}</span>`;
    if (k) return `<span class="kw">${k}</span>`;
    if (v) return `<span class="fn">${v}</span>`;
    return m;
  });
}
let codeSeq = 0;
function code(title, text, lang) {
  const id = `code${++codeSeq}`;
  return `<div class="code"><div class="cap"><span>${esc(title)}</span><button class="btn small" data-copy="${id}">Copy</button></div><pre id="${id}" data-raw="${esc(text)}">${highlight(text, lang)}</pre></div>`;
}

/* ---------- drawer ---------- */

function openDrawer(html) {
  $('#drawer').innerHTML = `<button class="btn small x" data-close aria-label="Close">Close</button>${html}`;
  $('#drawer').classList.add('open'); $('#scrim').classList.add('open'); $('#drawer').scrollTop = 0;
}
function closeDrawer() { $('#drawer').classList.remove('open'); $('#scrim').classList.remove('open'); }

/* ---------- data helpers ---------- */

function buildIndexes() {
  D.techById = Object.fromEntries(D.techniques.map((t) => [t.id, t]));
  D.actorById = Object.fromEntries(D.actors.map((a) => [a.id, a]));
  D.actorsByTech = {};
  D.actors.forEach((a) => a.techniques.forEach((t) => { (D.actorsByTech[t] ||= []).push(a); }));
  D.parentActors = {};
  D.actors.forEach((a) => a.techniques.forEach((t) => { const p = t.split('.')[0]; (D.parentActors[p] ||= new Set()).add(a.id); }));
}
const huntFor = (tid) => {
  const t = D.techById[tid]; if (!t || !t.hunt) return null;
  return { tpl: D.hunts.techniques[t.hunt], exact: t.hunt_exact };
};

/* ---------- views ---------- */

const views = {};

views.overview = () => {
  const s = D.summary, c = s.counts;
  const feedsOk = s.feeds.filter((f) => f.ok).length;
  let used = 0, usedHunt = 0;
  D.actors.forEach((a) => a.techniques.forEach((t) => { used++; if (D.techById[t] && D.techById[t].hunt) usedHunt++; }));
  const covPct = used ? usedHunt / used : 0;
  const recent = s.recent_kev.map((k) => `<tr class="click" data-cve="${esc(k.id)}"><td class="mono">${esc(k.id)}</td><td>${esc(k.vendor)} ${esc(k.product)}</td><td class="faint">${esc(k.added)}</td><td>${k.ransom ? '<span class="chip crit">ransomware</span>' : ''}</td></tr>`).join('');
  const topActors = D.actors.slice(0, 8).map((a) => ({ name: a.name, value: a.techniques.length, href: `#/actors/${a.id}` }));
  const cutoff = new Date(Date.now() - 30 * 864e5).toISOString().slice(0, 10);
  const recentK = D.kev.filter((k) => (k.added || '') >= cutoff);
  const recentR = recentK.filter((k) => k.ransom).length;
  const crit = s.by_band.critical || 0;
  const bandTotal = Object.values(s.by_band).reduce((a, b) => a + b, 0) || 1;
  const stamp = new Date(s.generated).toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
  return `
  <div class="brief"><div class="date">Briefing for ${esc(stamp)}</div>
    <p>${fmt(crit)} indicators score critical today. ${fmt(recentK.length)} vulnerabilities joined the exploited list in the last 30 days${recentR ? `, ${fmt(recentR)} of them used in ransomware` : ''}.</p>
    <p class="sub">Your hunt library covers ${pct(covPct)} of the techniques that ${fmt(c.actors)} tracked actors use. <a href="#/actors">Pick an actor</a> to get a hunt pack for what it does, or <a href="#/vulns">start with the vulnerabilities</a> attackers are using now.</p></div>
  <div class="strip">
    <div><div class="v">${fmt(c.iocs)}</div><div class="k">scored indicators, ${fmt(c.aging)} aging</div></div>
    <div><div class="v">${fmt(c.kev)}</div><div class="k">exploited vulnerabilities</div></div>
    <div><div class="v">${fmt(c.actors)}</div><div class="k">actors, ATT&amp;CK v${esc(s.attack_version || '?')}</div></div>
    <div><div class="v">${c.hunt_templates}</div><div class="k">hunt templates</div></div>
    <div><div class="v">${feedsOk} of ${s.feeds.length}</div><div class="k">feeds healthy</div></div>
  </div>
  <div class="grid g-2" style="margin-bottom:16px">
    <div class="card"><div class="hd"><h2>Indicators by severity</h2><a href="#/iocs">Explore</a></div>
      <div class="stack" role="img" aria-label="Severity split">${['critical', 'high', 'medium', 'low'].map((b) => `<i style="width:${((s.by_band[b] || 0) / bandTotal) * 100}%;background:${BAND_COLORS[b]}"></i>`).join('')}</div>
      <div class="stack-legend">${['critical', 'high', 'medium', 'low'].filter((b) => s.by_band[b]).map((b) => `<span><i style="background:${BAND_COLORS[b]}"></i>${b}<b>${fmt(s.by_band[b])}</b></span>`).join('')}</div></div>
    <div class="card"><div class="hd"><h2>Indicators by source</h2></div>
      ${bars(Object.entries(s.by_source).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ name: SRC_NAMES[k] || k, value: v })))}</div>
  </div>
  <div class="grid g-2" style="margin-bottom:16px">
    <div class="card"><div class="hd"><h2>Exploited vulnerabilities added per year</h2><a href="#/vulns">Open list</a></div>${columns(s.kev_by_year.map(([y, n]) => ({ label: y, value: n })))}</div>
    <div class="card"><div class="hd"><h2>Most affected vendors</h2></div>${bars(s.kev_vendors.map(([n, v]) => ({ name: n, value: v })), { color: 'linear-gradient(90deg,#3a4aa8,#7b8cff)' })}</div>
  </div>
  <div class="grid g-2" style="margin-bottom:16px">
    <div class="card"><div class="hd"><h2>Most used techniques across actors</h2><a href="#/matrix">Matrix</a></div>
      ${bars(s.top_techniques.slice(0, 10).map((t) => ({ name: `${t.id} ${t.name}`, value: t.actors, href: `#/matrix/${t.id}` })))}</div>
    <div class="card"><div class="hd"><h2>Actors with the widest technique range</h2><a href="#/actors">All actors</a></div>${bars(topActors)}</div>
  </div>
  <div class="grid g-2">
    <div class="card tight"><div class="hd" style="padding:16px 18px 0"><h2>Newest exploited vulnerabilities</h2></div><div class="tbl-wrap"><table><tbody>${recent}</tbody></table></div></div>
    <div class="card tight"><div class="hd" style="padding:16px 18px 0"><h2>Feed health</h2></div><div class="tbl-wrap"><table><tbody>
      ${s.feeds.map((f) => `<tr><td><span class="dot ${f.ok ? '' : 'bad'}" style="display:inline-block;margin-right:8px"></span>${esc(f.name)}</td><td class="faint">${esc(f.kind)}</td><td class="num">${fmt(f.count)}</td></tr>`).join('')}
    </tbody></table></div></div>
  </div>`;
};

/* Indicators */
const ioc = { q: '', type: '', band: '', src: '', status: '', min: 0, sort: 's', dir: -1, page: 0, defang: true };
const IOC_PAGE = 50;
function iocFiltered() {
  const q = ioc.q.trim().toLowerCase();
  let rows = D.iocs.filter((i) =>
    (!ioc.type || i.t === ioc.type) && (!ioc.band || i.b === ioc.band) && (!ioc.src || i.src.includes(ioc.src)) &&
    (!ioc.status || i.st === ioc.status) && i.s >= ioc.min &&
    (!q || i.v.toLowerCase().includes(q) || (i.m.malware || '').toLowerCase().includes(q)));
  const k = ioc.sort;
  rows = rows.slice().sort((a, b) => {
    const av = k === 'n' ? a.n : k === 'l' ? a.l : k === 'v' ? a.v : a.s;
    const bv = k === 'n' ? b.n : k === 'l' ? b.l : k === 'v' ? b.v : b.s;
    return (av > bv ? 1 : av < bv ? -1 : 0) * ioc.dir;
  });
  return rows;
}
function iocTable() {
  const rows = iocFiltered(); const pages = Math.max(1, Math.ceil(rows.length / IOC_PAGE));
  ioc.page = Math.min(ioc.page, pages - 1);
  const slice = rows.slice(ioc.page * IOC_PAGE, (ioc.page + 1) * IOC_PAGE);
  const th = (k, label, cls = '') => `<th class="sortable ${cls}" data-sort="${k}">${label}${ioc.sort === k ? (ioc.dir > 0 ? ' ▲' : ' ▼') : ''}</th>`;
  $('#ioc-count').textContent = `${fmt(rows.length)} indicators`;
  $('#ioc-table').innerHTML = `<div class="tbl-wrap"><table><thead><tr>${th('v', 'Indicator')}<th>Type</th>${th('s', 'Score')}<th>Severity</th>${th('n', 'Sources')}${th('l', 'Last seen')}<th>Context</th></tr></thead><tbody>
    ${slice.map((i) => `<tr class="click" data-ioc="${esc(i.t)}|${esc(i.v)}"><td class="mono"><span class="clip" title="${esc(ioc.defang && i.t === 'url' ? defang(i.v) : i.v)}">${esc(ioc.defang && i.t === 'url' ? defang(i.v) : i.v)}</span></td>
      <td><span class="chip">${esc(i.t)}</span></td><td>${scoreBar(i.s, i.b)}</td><td>${chipBand(i.b)}${i.st === 'aging' ? '<span class="chip aging">aging</span>' : ''}</td>
      <td>${i.src.map((s) => `<span class="chip">${esc(SRC_NAMES[s] || s)}</span>`).join('')}</td><td class="faint">${esc(i.l)}</td>
      <td class="faint">${esc(i.m.malware || (i.m.lists ? `${i.m.lists} blocklists` : '') || i.m.sbl || '')}</td></tr>`).join('') || '<tr><td colspan="7" class="empty">No indicators match these filters.</td></tr>'}
    </tbody></table></div>
    <div class="pager"><span>Page ${ioc.page + 1} of ${pages}</span><span class="btns"><button class="btn small" data-ipage="-1" ${ioc.page === 0 ? 'disabled' : ''}>Previous</button><button class="btn small" data-ipage="1" ${ioc.page >= pages - 1 ? 'disabled' : ''}>Next</button></span></div>`;
}
views.iocs = () => {
  const s = D.summary;
  const srcOpts = Object.keys(s.by_source).map((k) => `<option value="${esc(k)}">${esc(SRC_NAMES[k] || k)}</option>`).join('');
  setTimeout(iocTable, 0);
  return `<h1>Indicators</h1>
  <p class="lede">Scored by how many independent sources agree and how fresh the sighting is. Indicators that fall out of every feed do not vanish: their score decays until they expire. URLs are shown defanged by default.</p>
  <div class="toolbar">
    <input type="text" id="ioc-q" class="grow" placeholder="Filter by IP, URL fragment or malware name" value="${esc(ioc.q)}" aria-label="Filter indicators">
    <select id="ioc-type" aria-label="Type"><option value="">All types</option><option value="ip">IP</option><option value="cidr">CIDR</option><option value="url">URL</option></select>
    <select id="ioc-band" aria-label="Severity"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option></select>
    <select id="ioc-src" aria-label="Source"><option value="">All sources</option>${srcOpts}</select>
    <select id="ioc-status" aria-label="Status"><option value="">Active and aging</option><option value="active">Active</option><option value="aging">Aging</option></select>
    <label class="check">Min score <input type="range" id="ioc-min" min="0" max="100" value="${ioc.min}"><b id="ioc-min-v">${ioc.min}</b></label>
    <label class="check"><input type="checkbox" id="ioc-defang" ${ioc.defang ? 'checked' : ''}> Defang URLs</label>
  </div>
  <div class="toolbar"><span class="muted" id="ioc-count"></span><span class="grow"></span>
    <button class="btn" data-export="csv">Export filtered CSV</button>
    <button class="btn" data-export="secops">Export SecOps list</button>
    <a class="btn" href="exports/sentinel_watchlist_ips.csv" download>Sentinel watchlist (IPs)</a>
    <a class="btn" href="exports/secops_reference_ips.txt" download>SecOps reference list (IPs)</a></div>
  <div class="card tight" id="ioc-table"></div>`;
};
function bindIocs() {
  const set = (id, v) => { const el = $(id); if (el) el.value = v; };
  set('#ioc-type', ioc.type); set('#ioc-band', ioc.band); set('#ioc-src', ioc.src); set('#ioc-status', ioc.status);
  const on = (id, ev, fn) => { const el = $(id); if (el) el.addEventListener(ev, fn); };
  on('#ioc-q', 'input', (e) => { ioc.q = e.target.value; ioc.page = 0; iocTable(); });
  on('#ioc-type', 'change', (e) => { ioc.type = e.target.value; ioc.page = 0; iocTable(); });
  on('#ioc-band', 'change', (e) => { ioc.band = e.target.value; ioc.page = 0; iocTable(); });
  on('#ioc-src', 'change', (e) => { ioc.src = e.target.value; ioc.page = 0; iocTable(); });
  on('#ioc-status', 'change', (e) => { ioc.status = e.target.value; ioc.page = 0; iocTable(); });
  on('#ioc-min', 'input', (e) => { ioc.min = +e.target.value; $('#ioc-min-v').textContent = ioc.min; ioc.page = 0; iocTable(); });
  on('#ioc-defang', 'change', (e) => { ioc.defang = e.target.checked; iocTable(); });
}
function iocDrawer(key) {
  const [t, ...rest] = key.split('|'); const v = rest.join('|');
  const i = D.iocs.find((x) => x.t === t && x.v === v); if (!i) return;
  const tpl = i.t === 'url' ? D.hunts.ioc.url : D.hunts.ioc.ip;
  const inline = i.t === 'url'
    ? `DeviceNetworkEvents\n| where RemoteUrl has "${i.v.replace(/^https?:\/\//, '').split('/')[0]}"\n| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteUrl`
    : `DeviceNetworkEvents\n| where RemoteIP == "${i.v}"\n| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteIP, RemotePort`;
  openDrawer(`<h2 class="mono">${esc(ioc.defang && i.t === 'url' ? defang(i.v) : i.v)}</h2>
    <div>${chipBand(i.b)}<span class="chip">${esc(i.t)}</span>${i.st === 'aging' ? '<span class="chip aging">aging</span>' : '<span class="chip ok">active</span>'}</div>
    <dl class="kv"><dt>Score</dt><dd>${scoreBar(i.s, i.b)}</dd><dt>Sources</dt><dd>${i.src.map((s) => `<span class="chip">${esc(SRC_NAMES[s] || s)}</span>`).join('')}</dd>
    <dt>First seen</dt><dd>${esc(i.f)}</dd><dt>Last seen</dt><dd>${esc(i.l)}</dd>
    ${Object.entries(i.m).map(([k, val]) => `<dt>${esc(k)}</dt><dd>${esc(val)}</dd>`).join('')}</dl>
    <button class="btn small" data-copyval="${esc(i.v)}">Copy raw value</button>
    <h3 style="margin-top:22px">Check your telemetry for this indicator</h3>
    ${code('KQL, Defender for Endpoint', inline, 'kql')}
    <h3>Match the whole list</h3>
    ${code('KQL, Sentinel watchlist', tpl.kql, 'kql')}${code('YARA-L, SecOps reference list', tpl.yaral, 'yaral')}
    <div class="note">Handle indicators carefully. Do not browse to a listed URL from a work machine.</div>`);
}
function exportIocs(kind) {
  const rows = iocFiltered();
  if (kind === 'csv') {
    const body = rows.map((r) => [r.v, r.t, r.s, r.b, r.src.join(';'), r.f, r.l, r.m.malware || ''].map((x) => `"${String(x).replace(/"/g, '""')}"`).join(','));
    download('intel-to-hunt-indicators.csv', ['indicator,type,score,severity,sources,first_seen,last_seen,malware', ...body].join('\n'), 'text/csv');
  } else {
    download('intel-to-hunt-secops-reference.txt', rows.filter((r) => r.t !== 'url').map((r) => r.v).join('\n') + '\n');
  }
  toast(`Exported ${fmt(rows.length)} rows`);
}

/* Threat actors */
const actorState = { q: '', sort: 'tech' };
views.actors = (id) => id ? actorDetail(id) : actorList();
function actorList() {
  setTimeout(renderActorGrid, 0);
  return `<h1>Threat actors</h1><p class="lede">Intrusion sets from MITRE ATT&amp;CK with their documented techniques. Open an actor to see its techniques by tactic and a ready to use hunt pack.</p>
  <div class="toolbar"><input type="text" id="actor-q" class="grow" placeholder="Search by name, alias or technique ID (for example APT29, Lazarus, T1059.001)" value="${esc(actorState.q)}" aria-label="Search actors">
  <select id="actor-sort" aria-label="Sort"><option value="tech">Most techniques</option><option value="name">Name</option><option value="cov">Best hunt coverage</option><option value="recent">Recently updated</option></select>
  <span class="muted" id="actor-count"></span></div><div class="grid g-3" id="actor-grid"></div>`;
}
function actorCoverage(a) {
  const withHunt = a.techniques.filter((t) => D.techById[t] && D.techById[t].hunt).length;
  return a.techniques.length ? withHunt / a.techniques.length : 0;
}
function renderActorGrid() {
  const q = actorState.q.trim().toLowerCase();
  let list = D.actors.filter((a) => !q || a.name.toLowerCase().includes(q) || a.aliases.some((x) => x.toLowerCase().includes(q)) || a.id.toLowerCase() === q || a.techniques.some((t) => t.toLowerCase() === q));
  const s = actorState.sort;
  list = list.slice().sort((a, b) => s === 'name' ? a.name.localeCompare(b.name) : s === 'cov' ? actorCoverage(b) - actorCoverage(a) : s === 'recent' ? b.modified.localeCompare(a.modified) : b.techniques.length - a.techniques.length);
  $('#actor-count').textContent = `${fmt(list.length)} actors`;
  $('#actor-sel') && ($('#actor-sel').value = actorState.sort);
  $('#actor-grid').innerHTML = list.map((a) => {
    const cov = actorCoverage(a);
    return `<a class="card actor" href="#/actors/${esc(a.id)}"><span class="id">${esc(a.id)}</span><h3>${esc(a.name)}</h3>
      <div>${a.aliases.slice(0, 3).map((x) => `<span class="chip">${esc(x)}</span>`).join('')}</div><p>${esc(a.desc)}</p>
      <div class="meter" title="Hunt coverage ${pct(cov)}"><i style="width:${cov * 100}%"></i></div>
      <div class="faint" style="margin-top:6px;font-size:12px">${a.techniques.length} techniques · ${a.software.length} tools · ${pct(cov)} hunt coverage</div></a>`;
  }).join('') || '<div class="empty">No actors match.</div>';
}
const actorTab = { v: 'techniques' };
function actorDetail(id) {
  const a = D.actorById[id]; if (!a) return '<div class="empty">Actor not found.</div>';
  const cov = actorCoverage(a);
  const byTactic = {};
  a.techniques.forEach((tid) => { const t = D.techById[tid]; if (!t) return; (t.tactics.length ? t.tactics : ['other']).forEach((tac) => { (byTactic[tac] ||= []).push(t); }); });
  const tacticBlocks = D.summary.tactic_order.filter((t) => byTactic[t]).map((tac) => `
    <div class="card" style="margin-bottom:14px"><div class="hd"><h2>${esc(TACTIC_NAMES[tac] || tac)}</h2><span class="muted">${byTactic[tac].length} techniques</span></div>
    <div class="tbl-wrap"><table><tbody>${byTactic[tac].map((t) => `<tr class="click" data-tech="${esc(t.id)}"><td class="mono" style="width:110px">${esc(t.id)}</td><td>${esc(t.name)}</td>
      <td style="width:150px">${t.hunt ? (t.hunt_exact ? '<span class="chip ok">hunt ready</span>' : '<span class="chip accent">parent hunt</span>') : '<span class="chip">no template</span>'}</td></tr>`).join('')}</tbody></table></div></div>`).join('');
  const tpls = {};
  a.techniques.forEach((tid) => { const t = D.techById[tid]; if (t && t.hunt) (tpls[t.hunt] ||= []).push(tid); });
  const tplIds = Object.keys(tpls).sort();
  const gaps = a.techniques.filter((t) => D.techById[t] && !D.techById[t].hunt);
  const huntCards = tplIds.map((tid) => { const h = D.hunts.techniques[tid];
    return `<details class="card" style="margin-bottom:12px"><summary style="cursor:pointer;display:flex;gap:10px;align-items:center;flex-wrap:wrap"><span class="chip accent mono">${esc(tid)}</span><b>${esc(h.name)}</b><span class="chip">${esc(TACTIC_NAMES[h.tactic] || h.tactic)}</span><span class="faint" style="margin-left:auto;font-size:12px">covers ${tpls[tid].map(esc).join(', ')}</span></summary>
      <p class="muted">${esc(h.note)}</p>${code('KQL, Sentinel and Defender', h.kql, 'kql')}${h.yaral ? code('YARA-L 2.0, Google SecOps', h.yaral, 'yaral') : '<div class="note">No YARA-L version for this template: the telemetry needs a custom mapping.</div>'}
      <p class="faint" style="font-size:12.5px">Likely false positives: ${esc(h.false_positives)}</p></details>`; }).join('');
  const tab = actorTab.v;
  const swSrc = a.software;
  return `<p><a href="#/actors">&larr; All actors</a></p>
  <h1>${esc(a.name)} <span class="faint mono" style="font-size:14px">${esc(a.id)}</span></h1>
  <div style="margin-bottom:12px">${a.aliases.map((x) => `<span class="chip">${esc(x)}</span>`).join('')}</div>
  <p class="lede">${esc(a.desc)} <a href="${esc(safeUrl(a.url))}" target="_blank" rel="noopener">Source: MITRE ATT&amp;CK</a></p>
  <div class="grid g-kpi">
    <div class="card kpi"><div class="label">Techniques</div><div class="value">${a.techniques.length}</div></div>
    <div class="card kpi"><div class="label">Tools and malware</div><div class="value">${a.software.length}</div></div>
    <div class="card kpi accent"><div class="label">Hunt coverage</div><div class="value">${pct(cov)}</div><div class="delta">${tplIds.length} templates cover ${a.techniques.length - gaps.length} techniques</div></div>
    <div class="card kpi"><div class="label">Updated</div><div class="value" style="font-size:20px;margin-top:10px">${esc(a.modified)}</div></div></div>
  <div class="tabs" role="tablist">${[['techniques', 'Techniques'], ['hunts', `Hunt pack (${tplIds.length})`], ['software', 'Tools'], ['matrix', 'Matrix view']].map(([k, l]) => `<button class="tab ${tab === k ? 'active' : ''}" data-atab="${k}">${l}</button>`).join('')}</div>
  <div ${tab === 'techniques' ? '' : 'hidden'}>${tacticBlocks}</div>
  <div ${tab === 'hunts' ? '' : 'hidden'}>
    <div class="toolbar"><button class="btn primary" data-pack="kql" data-actor="${esc(a.id)}">Download all KQL</button><button class="btn" data-pack="yaral" data-actor="${esc(a.id)}">Download all YARA-L</button>
    <span class="muted">${gaps.length} techniques have no template yet</span></div>
    <div class="note warn-note">These are starter hunts, not finished detections. They have not been run against a live tenant. Review the logic, check your table names and test before alerting.</div>
    ${huntCards || '<div class="empty">No templates match this actor yet.</div>'}
    ${gaps.length ? `<div class="card"><h3>Coverage gaps</h3><p class="muted">Techniques used by this actor with no hunt template:</p>${gaps.map((g) => `<span class="chip mono" title="${esc(D.techById[g].name)}">${esc(g)}</span>`).join('')}</div>` : ''}</div>
  <div ${tab === 'software' ? '' : 'hidden'}><div class="card">${swSrc.map((x) => `<span class="chip ${x.type === 'malware' ? 'crit' : ''}" title="${esc(x.id)}">${esc(x.name)}</span>`).join('') || '<span class="muted">None recorded.</span>'}</div></div>
  <div ${tab === 'matrix' ? '' : 'hidden'}>${tab === 'matrix' ? matrixHtml(a.id) : ''}</div>`;
}
function packText(a, kind) {
  const ids = [...new Set(a.techniques.map((t) => D.techById[t] && D.techById[t].hunt).filter(Boolean))].sort();
  const head = kind === 'kql'
    ? `// Intel to Hunt, starter KQL hunt pack for ${a.name} (${a.id})\n// Starter queries. Test in your own workspace before alerting.\n`
    : `// Intel to Hunt, starter YARA-L pack for ${a.name} (${a.id})\n// Starter rules. Validate in your SecOps rules editor before enabling.\n`;
  return head + ids.map((id) => { const h = D.hunts.techniques[id]; const body = kind === 'kql' ? h.kql : h.yaral; return body ? `\n// ---- ${id} ${h.name} ----\n${body}\n` : ''; }).join('');
}

/* ATT&CK matrix */
const matrixState = { actor: '' };
function matrixHtml(actorId) {
  const actor = actorId ? D.actorById[actorId] : null;
  const used = actor ? new Set(actor.techniques.map((t) => t.split('.')[0])) : null;
  const parents = D.techniques.filter((t) => !t.sub);
  const max = Math.max(1, ...parents.map((t) => (D.parentActors[t.id] || new Set()).size));
  const cols = D.summary.tactic_order.map((tac) => {
    const cells = parents.filter((t) => t.tactics.includes(tac)).sort((a, b) => a.name.localeCompare(b.name));
    return `<div class="mcol"><div class="mhead">${esc(TACTIC_NAMES[tac])}<small>${cells.length} techniques</small></div>${cells.map((t) => {
      const n = (D.parentActors[t.id] || new Set()).size;
      const on = used ? used.has(t.id) : n > 0;
      const alpha = used ? (on ? 0.55 : 0) : (n ? 0.1 + 0.6 * (n / max) : 0);
      return `<button class="cell ${on ? '' : 'heat-0'}" data-tech="${esc(t.id)}" style="background:rgba(76,201,240,${alpha.toFixed(2)});${used && on ? 'border-color:#4cc9f0' : ''}" title="${esc(t.id)} ${esc(t.name)}">${t.hunt ? '<i class="hd-dot" title="Hunt template available"></i>' : ''}${esc(t.name)}<span class="n">${t.id}${used ? '' : ` · ${n}`}</span></button>`;
    }).join('')}</div>`;
  }).join('');
  return `<div class="legend-line"><span>${actor ? `Highlighting <b>${esc(actor.name)}</b>` : 'Colour shows how many actors use each technique'}</span>
    <span class="ramp">${[0.1, 0.25, 0.4, 0.55, 0.7].map((a) => `<i style="background:rgba(76,201,240,${a})"></i>`).join('')}</span>
    <span><i class="hd-dot" style="display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--ok);margin-right:6px"></i>hunt template available</span></div>
    <div class="matrix" style="grid-template-columns:repeat(${D.summary.tactic_order.length},minmax(148px,1fr))">${cols}</div>`;
}
views.matrix = (id) => {
  if (id && D.techById[id]) setTimeout(() => techDrawer(id), 50);
  return `<h1>ATT&amp;CK matrix</h1><p class="lede">Every enterprise technique, shaded by how many tracked actors use it. Pick an actor to see its footprint. Green dots mark techniques that have a hunt template.</p>
  <div class="toolbar"><select id="matrix-actor" aria-label="Actor"><option value="">All actors</option>${D.actors.map((a) => `<option value="${esc(a.id)}" ${matrixState.actor === a.id ? 'selected' : ''}>${esc(a.name)}</option>`).join('')}</select></div>
  <div class="card" id="matrix-body">${matrixHtml(matrixState.actor)}</div>`;
};
function techDrawer(id) {
  const t = D.techById[id]; if (!t) return;
  const parent = t.id.split('.')[0];
  const subs = D.techniques.filter((x) => x.sub && x.id.startsWith(t.id + '.'));
  const actors = (D.actorsByTech[t.id] || []).concat(...subs.map((s) => D.actorsByTech[s.id] || []));
  const uniq = [...new Map(actors.map((a) => [a.id, a])).values()];
  const h = huntFor(t.id) || (subs.length ? null : null);
  const hunt = h || (D.techById[parent] && huntFor(parent));
  openDrawer(`<h2>${esc(t.name)}</h2><div><span class="chip accent mono">${esc(t.id)}</span>${t.tactics.map((x) => `<span class="chip">${esc(TACTIC_NAMES[x] || x)}</span>`).join('')}</div>
    <p class="muted">${esc(t.desc)} <a href="${esc(safeUrl(t.url))}" target="_blank" rel="noopener">MITRE ATT&amp;CK</a></p>
    <dl class="kv"><dt>Platforms</dt><dd>${esc(t.platforms.join(', ') || 'n/a')}</dd><dt>Data sources</dt><dd>${esc(t.data_sources.join(', ') || 'n/a')}</dd><dt>Actors using it</dt><dd>${uniq.length}</dd></dl>
    ${subs.length ? `<h3>Sub-techniques</h3><div>${subs.map((s) => `<span class="chip mono" style="cursor:pointer" data-tech="${esc(s.id)}">${esc(s.id)} ${esc(s.name)}</span>`).join('')}</div>` : ''}
    <h3 style="margin-top:18px">Actors</h3><div>${uniq.slice(0, 40).map((a) => `<a class="chip" href="#/actors/${esc(a.id)}">${esc(a.name)}</a>`).join('') || '<span class="muted">None recorded.</span>'}${uniq.length > 40 ? `<span class="faint">+${uniq.length - 40} more</span>` : ''}</div>
    <h3 style="margin-top:18px">Hunt</h3>${hunt ? `${hunt.exact ? '' : '<div class="note">No sub-technique template yet, showing the parent technique hunt.</div>'}<p class="muted">${esc(hunt.tpl.name)}</p>${code('KQL', hunt.tpl.kql, 'kql')}${hunt.tpl.yaral ? code('YARA-L', hunt.tpl.yaral, 'yaral') : ''}` : '<div class="note">No hunt template for this technique yet. Contributions welcome.</div>'}`);
}

/* Vulnerabilities */
const vuln = { q: '', ransom: false, vendor: '', sort: 'prio', dir: -1, page: 0, recent: false };
const V_PAGE = 25;
function vulnFiltered() {
  const q = vuln.q.trim().toLowerCase();
  const cutoff = new Date(Date.now() - 30 * 864e5).toISOString().slice(0, 10);
  return D.kev.filter((k) => (!vuln.ransom || k.ransom) && (!vuln.vendor || k.vendor === vuln.vendor) && (!vuln.recent || (k.added || '') >= cutoff) &&
    (!q || k.id.toLowerCase().includes(q) || (k.name || '').toLowerCase().includes(q) || (k.product || '').toLowerCase().includes(q) || (k.vendor || '').toLowerCase().includes(q)))
    .sort((a, b) => { const f = vuln.sort; const av = f === 'epss' ? (a.epss ?? -1) : f === 'added' ? a.added : f === 'id' ? a.id : a.prio; const bv = f === 'epss' ? (b.epss ?? -1) : f === 'added' ? b.added : f === 'id' ? b.id : b.prio; return (av > bv ? 1 : av < bv ? -1 : 0) * vuln.dir; });
}
function vulnTable() {
  const rows = vulnFiltered(); const pages = Math.max(1, Math.ceil(rows.length / V_PAGE)); vuln.page = Math.min(vuln.page, pages - 1);
  const th = (k, l, c = '') => `<th class="sortable ${c}" data-vsort="${k}">${l}${vuln.sort === k ? (vuln.dir > 0 ? ' ▲' : ' ▼') : ''}</th>`;
  $('#v-count').textContent = `${fmt(rows.length)} vulnerabilities`;
  $('#v-table').innerHTML = `<div class="tbl-wrap"><table><thead><tr>${th('id', 'CVE')}<th>Product</th><th>Weakness</th>${th('added', 'Added')}${th('epss', 'EPSS', 'num')}${th('prio', 'Priority')}<th></th></tr></thead><tbody>
  ${rows.slice(vuln.page * V_PAGE, (vuln.page + 1) * V_PAGE).map((k) => {
    const b = k.prio >= 85 ? 'critical' : k.prio >= 65 ? 'high' : k.prio >= 40 ? 'medium' : 'low';
    return `<tr class="click" data-cve="${esc(k.id)}"><td class="mono">${esc(k.id)}</td><td><b>${esc(k.vendor)}</b> ${esc(k.product)}<div class="faint" style="font-size:12px">${esc(k.name)}</div></td>
    <td class="faint">${esc(k.cwes.join(', '))}</td><td class="faint">${esc(k.added)}</td><td class="num">${k.epss == null ? '<span class="faint">n/a</span>' : pct(k.epss, 1)}</td><td>${scoreBar(k.prio, b)}</td><td>${k.ransom ? '<span class="chip crit">ransomware</span>' : ''}</td></tr>`;
  }).join('') || '<tr><td colspan="7" class="empty">No vulnerabilities match.</td></tr>'}</tbody></table></div>
  <div class="pager"><span>Page ${vuln.page + 1} of ${pages}</span><span class="btns"><button class="btn small" data-vpage="-1" ${vuln.page === 0 ? 'disabled' : ''}>Previous</button><button class="btn small" data-vpage="1" ${vuln.page >= pages - 1 ? 'disabled' : ''}>Next</button></span></div>`;
}
views.vulns = () => {
  setTimeout(vulnTable, 0);
  const vendors = [...new Set(D.kev.map((k) => k.vendor))].sort();
  return `<h1>Exploited vulnerabilities</h1><p class="lede">The CISA Known Exploited Vulnerabilities catalog, enriched with the FIRST EPSS exploit probability and ranked by a simple priority score so the ones most worth patching first rise to the top.</p>
  <div class="toolbar"><input type="text" id="v-q" class="grow" placeholder="Search CVE, vendor or product" value="${esc(vuln.q)}" aria-label="Search vulnerabilities">
  <select id="v-vendor" aria-label="Vendor"><option value="">All vendors</option>${vendors.map((v) => `<option ${vuln.vendor === v ? 'selected' : ''}>${esc(v)}</option>`).join('')}</select>
  <label class="check"><input type="checkbox" id="v-ransom" ${vuln.ransom ? 'checked' : ''}> Ransomware use</label>
  <label class="check"><input type="checkbox" id="v-recent" ${vuln.recent ? 'checked' : ''}> Added in last 30 days</label>
  <span class="muted" id="v-count"></span></div><div class="card tight" id="v-table"></div>`;
};
function bindVulns() {
  const on = (id, ev, fn) => { const el = $(id); if (el) el.addEventListener(ev, fn); };
  on('#v-q', 'input', (e) => { vuln.q = e.target.value; vuln.page = 0; vulnTable(); });
  on('#v-vendor', 'change', (e) => { vuln.vendor = e.target.value; vuln.page = 0; vulnTable(); });
  on('#v-ransom', 'change', (e) => { vuln.ransom = e.target.checked; vuln.page = 0; vulnTable(); });
  on('#v-recent', 'change', (e) => { vuln.recent = e.target.checked; vuln.page = 0; vulnTable(); });
}
function cveDrawer(id) {
  const k = D.kev.find((x) => x.id === id); if (!k) return;
  openDrawer(`<h2>${esc(k.id)}</h2><div>${k.ransom ? '<span class="chip crit">Used in ransomware</span>' : ''}<span class="chip">${esc(k.vendor)}</span><span class="chip">${esc(k.product)}</span></div>
  <p><b>${esc(k.name)}</b></p><p class="muted">${esc(k.desc)}</p>
  <dl class="kv"><dt>Priority</dt><dd>${k.prio} of 100</dd><dt>EPSS</dt><dd>${k.epss == null ? 'n/a' : `${pct(k.epss, 2)} chance of exploitation in 30 days, percentile ${pct(k.pct, 1)}`}</dd>
  <dt>Added</dt><dd>${esc(k.added)}</dd><dt>Federal due date</dt><dd>${esc(k.due)}</dd><dt>Weakness</dt><dd>${esc(k.cwes.join(', ') || 'n/a')}</dd><dt>Required action</dt><dd>${esc(k.action)}</dd></dl>
  <a class="btn" href="https://nvd.nist.gov/vuln/detail/${esc(k.id)}" target="_blank" rel="noopener">NVD record</a>
  <div class="note">Priority = 60% of the EPSS percentile, plus 25 if used by ransomware, plus 15 if added in the last 30 days (capped at 100).</div>`);
}

/* Hunt library */
const hl = { q: '', tactic: '' };
views.hunts = (id) => {
  if (id && D.hunts.techniques[id]) setTimeout(() => huntDrawer(id), 50);
  setTimeout(renderHuntGrid, 0);
  const ex = D.summary.exports;
  return `<h1>Hunt library</h1><p class="lede">${D.summary.counts.hunt_templates} starter hunts mapped to ATT&amp;CK techniques, each as Microsoft Sentinel and Defender KQL and, where the telemetry maps cleanly, Google SecOps YARA-L 2.0. Tune them, test them in your own tenant, then promote the good ones to detections.</p>
  <div class="grid g-2" style="margin-bottom:18px">
    <div class="card"><div class="hd"><h2>Indicator matching: Sentinel</h2></div><p class="muted">Load ${fmt(ex.ips)} scored IPs and ${fmt(ex.urls)} URLs as watchlists named <code>intel_to_hunt_ips</code> and <code>intel_to_hunt_urls</code>, then use the match query from any indicator.</p>
      <a class="btn" href="exports/sentinel_watchlist_ips.csv" download>IP watchlist CSV</a> <a class="btn" href="exports/sentinel_watchlist_urls.csv" download>URL watchlist CSV</a></div>
    <div class="card"><div class="hd"><h2>Indicator matching: Google SecOps</h2></div><p class="muted">Create reference lists named <code>intel_to_hunt_ips</code> (CIDR type) and <code>intel_to_hunt_urls</code> (string type) from these files, then enable the rules shown in each indicator.</p>
      <a class="btn" href="exports/secops_reference_ips.txt" download>IP list</a> <a class="btn" href="exports/secops_reference_urls.txt" download>URL list</a></div></div>
  <div class="toolbar"><input type="text" id="h-q" class="grow" placeholder="Search templates, for example powershell, ransomware, kerberos" value="${esc(hl.q)}" aria-label="Search hunts">
  <select id="h-tactic" aria-label="Tactic"><option value="">All tactics</option>${D.summary.tactic_order.map((t) => `<option value="${t}" ${hl.tactic === t ? 'selected' : ''}>${esc(TACTIC_NAMES[t])}</option>`).join('')}</select><span class="muted" id="h-count"></span></div>
  <div class="grid g-3" id="h-grid"></div>`;
};
function renderHuntGrid() {
  const q = hl.q.trim().toLowerCase();
  const list = Object.values(D.hunts.techniques).filter((h) => (!hl.tactic || h.tactic === hl.tactic) && (!q || (h.id + h.name + h.note + h.kql).toLowerCase().includes(q))).sort((a, b) => a.id.localeCompare(b.id));
  $('#h-count').textContent = `${list.length} templates`;
  $('#h-grid').innerHTML = list.map((h) => `<div class="card actor" data-hunt="${esc(h.id)}" tabindex="0"><span class="id">${esc(h.id)}</span><h3>${esc(h.name)}</h3>
    <span class="chip">${esc(TACTIC_NAMES[h.tactic] || h.tactic)}</span>${h.yaral ? '<span class="chip ok">KQL + YARA-L</span>' : '<span class="chip accent">KQL</span>'}<p>${esc(h.note)}</p></div>`).join('') || '<div class="empty">No templates match.</div>';
}
function huntDrawer(id) {
  const h = D.hunts.techniques[id]; if (!h) return;
  const actors = (D.actorsByTech[id] || []);
  openDrawer(`<h2>${esc(h.name)}</h2><div><span class="chip accent mono">${esc(h.id)}</span><span class="chip">${esc(TACTIC_NAMES[h.tactic] || h.tactic)}</span></div>
    <p class="muted">${esc(h.note)}</p><dl class="kv"><dt>Data sources</dt><dd>${esc(h.data_sources.join(', '))}</dd><dt>False positives</dt><dd>${esc(h.false_positives)}</dd><dt>Used by</dt><dd>${actors.length} actors directly</dd></dl>
    ${code('KQL, Sentinel and Defender', h.kql, 'kql')}${h.yaral ? code('YARA-L 2.0, Google SecOps', h.yaral, 'yaral') : '<div class="note">No YARA-L version: this behaviour needs a custom field mapping in SecOps.</div>'}
    <div class="note warn-note">Starter hunt. Not run against a live tenant. Check table and field names for your environment.</div>`);
}

/* Methodology */
views.method = () => `<h1>Methodology</h1><p class="lede">How the numbers are made, and what they do not mean.</p>
<div class="prose">
<div class="card"><h2>Sources</h2><ul>${D.summary.feeds.map((f) => `<li><b>${esc(f.name)}</b>: ${esc(f.kind)}. Licence note: ${esc(f.license)}. <a href="${esc(safeUrl(f.url))}" target="_blank" rel="noopener">Feed</a></li>`).join('')}
<li><b>CISA Known Exploited Vulnerabilities</b> catalog (public domain) and <b>FIRST EPSS</b> exploit probabilities.</li>
<li><b>MITRE ATT&amp;CK</b> enterprise data (v${esc(D.summary.attack_version || '?')}) for actors, techniques and software. ATT&amp;CK&reg; is a registered trademark of The MITRE Corporation, used under its terms of use.</li></ul></div>
<div class="card" style="margin-top:16px"><h2>Indicator score</h2>
<p>Each source has a weight that reflects how reliable its listings tend to be (Feodo 0.95, Spamhaus DROP 0.90, OpenPhish 0.80, IPsum 0.70, ET compromised 0.55, blocklist.de 0.35). For IPsum the weight is scaled by how many underlying blocklists include the address. Sources are combined as independent evidence: <code>base = 1 - product(1 - weight)</code>, shown on a 0 to 100 scale.</p>
<p>Then aging applies. An indicator seen in a feed today keeps its score. One that drops out of every feed decays with a half life of 14 days for IPs, 7 for URLs and 90 for netblocks, and expires after 45, 14 and 180 days. First and last seen dates are tracked in a history file the daily job commits, so aging builds up over time.</p>
<p>Severity: 90 and above critical, 75 to 89 high, 55 to 74 medium. Only indicators from a strong source or with two or more sources are published.</p></div>
<div class="card" style="margin-top:16px"><h2>Vulnerability priority</h2><p>Priority is 60% of the EPSS percentile, plus 25 if the CVE is known to be used by ransomware, plus 15 if it was added to the catalog in the last 30 days, capped at 100. Every CVE here is already confirmed exploited, so this ranks the urgent from the merely listed.</p></div>
<div class="card" style="margin-top:16px"><h2>Hunt templates</h2><p>Each template is a starting point written by hand for a technique, with KQL for Microsoft Sentinel and Defender and, where the telemetry maps cleanly, an equivalent YARA-L 2.0 rule for Google SecOps. A technique without its own template falls back to its parent technique template and says so.</p>
<div class="note warn-note"><b>Limits.</b> The queries have not been run against a live tenant. Table and field names differ between environments. Expect false positives and tune before alerting. Indicators are shared as evidence to investigate, not as proof of compromise. ATT&amp;CK actor data lists documented techniques, not everything an actor can do.</div></div>
<div class="card" style="margin-top:16px"><h2>Refresh</h2><p>A scheduled job rebuilds all data every day, so this page is a snapshot of ${esc(new Date(D.summary.generated).toUTCString())}. The whole project is open source.</p></div></div>`;

/* ---------- global search ---------- */

function gsearch(q) {
  q = q.trim().toLowerCase(); const box = $('#gresults');
  if (q.length < 2) { box.classList.remove('open'); box.innerHTML = ''; return; }
  const actors = D.actors.filter((a) => a.name.toLowerCase().includes(q) || a.aliases.some((x) => x.toLowerCase().includes(q))).slice(0, 5);
  const techs = D.techniques.filter((t) => t.id.toLowerCase().includes(q) || t.name.toLowerCase().includes(q)).slice(0, 5);
  const cves = D.kev.filter((k) => k.id.toLowerCase().includes(q) || (k.product || '').toLowerCase().includes(q)).slice(0, 5);
  const iocs = D.iocs.filter((i) => i.v.toLowerCase().includes(q)).slice(0, 5);
  const grp = (t, rows) => rows.length ? `<div class="grp">${t}</div>${rows.join('')}` : '';
  const html = grp('Actors', actors.map((a) => `<a href="#/actors/${esc(a.id)}"><b>${esc(a.name)}</b><span class="sub">${esc(a.id)}</span></a>`)) +
    grp('Techniques', techs.map((t) => `<a href="#/matrix/${esc(t.id)}"><b class="mono">${esc(t.id)}</b> ${esc(t.name)}</a>`)) +
    grp('Vulnerabilities', cves.map((k) => `<a href="#/vulns" data-cve="${esc(k.id)}"><b class="mono">${esc(k.id)}</b> ${esc(k.product)}</a>`)) +
    grp('Indicators', iocs.map((i) => `<a href="#/iocs" data-ioc="${esc(i.t)}|${esc(i.v)}"><span class="mono">${esc(i.t === 'url' ? defang(i.v).slice(0, 60) : i.v)}</span><span class="sub">${i.s}</span></a>`));
  box.innerHTML = html || '<div class="grp">No results</div>'; box.classList.add('open');
}

/* ---------- router and events ---------- */

function route() {
  closeDrawer();
  const parts = location.hash.replace(/^#\/?/, '').split('/'); const name = views[parts[0]] ? parts[0] : 'overview';
  $('#nav').innerHTML = NAV.map(([k, l]) => `<a href="#/${k}" class="${k === name ? 'active' : ''}">${ICONS[k === 'overview' ? 'overview' : k === 'iocs' ? 'iocs' : k === 'actors' ? 'actors' : k === 'matrix' ? 'matrix' : k === 'vulns' ? 'vulns' : k === 'hunts' ? 'hunts' : 'method']}${l}</a>`).join('');
  $('#view').innerHTML = views[name](parts[1]);
  if (name === 'iocs') bindIocs(); if (name === 'vulns') bindVulns();
  if (name === 'actors' && !parts[1]) {
    $('#actor-q').addEventListener('input', (e) => { actorState.q = e.target.value; renderActorGrid(); });
    $('#actor-sort').value = actorState.sort; $('#actor-sort').addEventListener('change', (e) => { actorState.sort = e.target.value; renderActorGrid(); });
  }
  if (name === 'matrix') $('#matrix-actor').addEventListener('change', (e) => { matrixState.actor = e.target.value; $('#matrix-body').innerHTML = matrixHtml(matrixState.actor); });
  if (name === 'hunts') {
    $('#h-q').addEventListener('input', (e) => { hl.q = e.target.value; renderHuntGrid(); });
    $('#h-tactic').addEventListener('change', (e) => { hl.tactic = e.target.value; renderHuntGrid(); });
  }
  window.scrollTo(0, 0);
}

document.addEventListener('click', (e) => {
  const t = e.target.closest('[data-copy],[data-copyval],[data-close],[data-tech],[data-cve],[data-ioc],[data-hunt],[data-sort],[data-vsort],[data-ipage],[data-vpage],[data-export],[data-atab],[data-pack]');
  if (!t) { if (!e.target.closest('.search')) $('#gresults').classList.remove('open'); return; }
  const d = t.dataset;
  if (d.copy) { const pre = document.getElementById(d.copy); copyText(pre.dataset.raw); }
  else if (d.copyval) copyText(d.copyval);
  else if (d.close !== undefined) closeDrawer();
  else if (d.tech) techDrawer(d.tech);
  else if (d.cve) { $('#gresults').classList.remove('open'); cveDrawer(d.cve); }
  else if (d.ioc) { $('#gresults').classList.remove('open'); setTimeout(() => iocDrawer(d.ioc), location.hash === '#/iocs' ? 0 : 80); }
  else if (d.hunt) huntDrawer(d.hunt);
  else if (d.sort) { ioc.dir = ioc.sort === d.sort ? -ioc.dir : (d.sort === 'v' ? 1 : -1); ioc.sort = d.sort; iocTable(); }
  else if (d.vsort) { vuln.dir = vuln.sort === d.vsort ? -vuln.dir : (d.vsort === 'id' ? 1 : -1); vuln.sort = d.vsort; vulnTable(); }
  else if (d.ipage) { ioc.page += +d.ipage; iocTable(); }
  else if (d.vpage) { vuln.page += +d.vpage; vulnTable(); }
  else if (d.export) exportIocs(d.export);
  else if (d.atab) { actorTab.v = d.atab; $('#view').innerHTML = views.actors(location.hash.split('/')[2]); }
  else if (d.pack) { const a = D.actorById[d.actor]; download(`${a.name.replace(/\W+/g, '_')}_${d.pack === 'kql' ? 'hunts.kql' : 'rules.yaral'}`, packText(a, d.pack)); toast('Hunt pack downloaded'); }
});
$('#scrim').addEventListener('click', closeDrawer);
$('#gsearch').addEventListener('input', (e) => gsearch(e.target.value));
document.addEventListener('keydown', (e) => {
  if (e.key === '/' && !/input|select|textarea/i.test(document.activeElement.tagName)) { e.preventDefault(); $('#gsearch').focus(); }
  if (e.key === 'Escape') { closeDrawer(); $('#gresults').classList.remove('open'); }
});
window.addEventListener('hashchange', route);

(async function init() {
  try {
    const names = ['summary', 'iocs', 'kev', 'actors', 'techniques', 'hunts'];
    const res = await Promise.all(names.map((n) => fetch(`data/${n}.json`).then((r) => { if (!r.ok) throw new Error(n); return r.json(); })));
    names.forEach((n, i) => { D[n] = res[i]; });
    Object.assign(TACTIC_NAMES, D.summary.tactic_names || {});
    buildIndexes();
    const age = (Date.now() - new Date(D.summary.generated)) / 36e5;
    const f = $('#fresh');
    f.innerHTML = `<span class="dot ${age > 48 ? 'bad' : age > 26 ? 'warn' : ''}"></span><span>Updated ${age < 1 ? 'just now' : age < 48 ? Math.round(age) + ' h ago' : Math.round(age / 24) + ' days ago'}</span>`;
    route();
  } catch (err) {
    $('#view').innerHTML = `<div class="empty">Could not load data files (${esc(err.message)}). If you opened this file directly, serve the docs folder with <code>python3 -m http.server -d docs</code>.</div>`;
  }
})();
})();
