import { analyzeLog } from './soc.js';
const $ = id => document.getElementById(id);

function render() {
  const alerts = analyzeLog($('log').value);
  $('rows').replaceChildren(...alerts.map(a => {
    const tr = document.createElement('tr');
    tr.className = a.sev === 'CRÍTICA' ? 'critica' : '';
    // textContent: un log malicioso se muestra como texto, nunca se ejecuta
    for (const v of [a.sev, a.ip, a.type, a.detail]) tr.insertCell().textContent = v;
    return tr;
  }));
  $('resumen').textContent = `${alerts.length} alertas`;
}

$('log').addEventListener('input', render);
$('file').addEventListener('change', async e => {
  const f = e.target.files[0];
  if (f) { $('log').value = await f.text(); render(); }
});
$('demo').addEventListener('click', () => {
  const t = 'Jan 10 10:00:00 srv sshd[1]: ';
  $('log').value = [
    ...Array(5).fill(t + 'Failed password for root from 203.0.113.5 port 50 ssh2'),
    t + 'Accepted password for root from 203.0.113.5 port 51 ssh2',
    '198.51.100.4 - - [x] "GET /ver?f=..%2F..%2Fetc%2Fpasswd HTTP/1.1" 403 9',
    '203.0.113.9 - - [x] "GET /item?id=1+UNION+SELECT+1 HTTP/1.1" 200 9',
  ].join('\n');
  render();
});
