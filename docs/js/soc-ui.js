import { analyzeLog, toCsv } from './soc.js';
const $ = id => document.getElementById(id);
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
let result = { alerts: [], read: 0, top: [] };

const visible = () => result.alerts.filter(a =>
  (!$('sev').value || a.sev === $('sev').value) &&
  `${a.ip} ${a.type}`.toLowerCase().includes($('q').value.toLowerCase()));

// textContent en todo: un log malicioso se muestra como texto, nunca se ejecuta
function paint() {
  const shown = visible();
  $('list').replaceChildren(...shown.slice(0, 200).map(a => {
    const box = el('article', `alert ${a.sev}`), head = el('div', 'head');
    const link = el('a', '', a.mitre);
    link.href = `https://attack.mitre.org/techniques/${a.mitre}/`; link.target = '_blank'; link.rel = 'noopener';
    head.append(el('span', 'badge', a.sev), el('strong', '', a.type), el('span', 'ip', a.ip), link, el('span', 'tip', `línea ${a.line}`));
    box.append(head, el('div', 'detail', a.detail), el('p', 'tip', `💡 ${a.tip}`));
    return box;
  }));
  if (shown.length > 200) $('list').append(el('p', 'tip', `Se muestran 200 de ${shown.length}. Exporta el CSV para verlas todas.`));
}

function run() {
  const text = $('log').value;
  result = analyzeLog(text);
  const n = sev => result.alerts.filter(a => a.sev === sev).length;
  $('nc').textContent = n('CRÍTICA'); $('na').textContent = n('ALTA'); $('nm').textContent = n('MEDIA');
  $('ni').textContent = new Set(result.alerts.map(a => a.ip)).size;
  $('info').textContent = text.trim() ? `${result.read} líneas reconocidas.` : 'Sin datos todavía.';
  $('topbox').classList.toggle('hidden', !result.top.length);
  $('top').replaceChildren(...result.top.map(([ip, total]) => {
    const row = el('div', 'bar'), bar = el('i');
    bar.style.width = `${(total / result.top[0][1]) * 100}%`;
    const track = el('div'); track.append(bar);
    row.append(el('span', '', ip), track, el('span', '', total));
    return row;
  }));
  paint();
}

const load = async f => { if (f) { $('log').value = await f.text(); run(); } };
$('log').addEventListener('input', run);
$('file').addEventListener('change', e => load(e.target.files[0]));
$('drop').addEventListener('dragover', e => { e.preventDefault(); $('drop').classList.add('over'); });
$('drop').addEventListener('dragleave', () => $('drop').classList.remove('over'));
$('drop').addEventListener('drop', e => { e.preventDefault(); $('drop').classList.remove('over'); load(e.dataTransfer.files[0]); });
$('sev').addEventListener('change', paint);
$('q').addEventListener('input', paint);
$('clear').addEventListener('click', () => { $('log').value = ''; $('file').value = ''; run(); });
$('csv').addEventListener('click', () => {
  const a = el('a');
  a.href = URL.createObjectURL(new Blob([toCsv(visible())], { type: 'text/csv' }));
  a.download = 'alertas.csv'; a.click(); URL.revokeObjectURL(a.href);
});
$('demo').addEventListener('click', () => {
  const s = 'Jan 10 10:00:00 srv sshd[1]: ';
  const w = (ip, path, code) => `${ip} - - [10/Jan/2026:10:00:00 +0100] "GET ${path} HTTP/1.1" ${code} 90`;
  $('log').value = [
    ...Array(6).fill(s + 'Failed password for root from 203.0.113.5 port 50 ssh2'),
    s + 'Accepted password for root from 203.0.113.5 port 51 ssh2',
    ...Array(5).fill(s + 'Failed password for invalid user admin from 192.0.2.77 port 52 ssh2'),
    w('198.51.100.4', '/ver?f=..%2F..%2Fetc%2Fpasswd', 403),
    w('198.51.100.4', '/.env', 404),
    w('203.0.113.9', '/item?id=1+UNION+SELECT+1', 200),
    w('203.0.113.9', '/buscar?q=%3Cscript%3Ealert(1)%3C/script%3E', 200),
  ].join('\n');
  run();
});
run();
