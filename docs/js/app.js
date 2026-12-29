import { subnet, password, sha256, decodeJwt } from './tools.js';
const $ = id => document.getElementById(id);
const show = (id, v) => { $(id).textContent = v; };
const pretty = o => Object.entries(o).map(([k, v]) => `${k}: ${v}`).join('\n');

const onCidr = () => { const r = subnet($('cidr').value); show('subred', r ? pretty(r) : 'Formato: 192.168.1.10/24'); };
$('cidr').addEventListener('input', onCidr);
$('gen').addEventListener('click', () => show('clave', password(Number($('len').value))));
$('texto').addEventListener('input', async e => show('hash', await sha256(e.target.value)));
$('jwt').addEventListener('input', e => {
  const r = decodeJwt(e.target.value);
  show('claims', r ? JSON.stringify(r, null, 2) : 'Token no válido');
});
onCidr();
