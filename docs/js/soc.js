const WEB = [
  ['Inyección SQL', /union\s+(all\s+)?select|'\s*or\s+'?\d+'?\s*=\s*'?\d|information_schema|sleep\(\d/i, 'T1190', 'Usa consultas preparadas y revisa la base de datos.'],
  ['XSS', /<script|javascript:|onerror\s*=/i, 'T1190', 'Escapa la salida y añade Content-Security-Policy.'],
  ['Path traversal', /\.\.\/|\/etc\/passwd/i, 'T1190', 'Valida rutas y limita los permisos del servidor web.'],
  ['Ficheros sensibles', /\/\.env\b|\/\.git\/|\/wp-config\.php/i, 'T1190', 'Bloquea esos ficheros y rota las claves si se sirvieron.'],
];
const SSH = /sshd(?:-session)?\[\d+\]: (Failed|Accepted) (?:password|publickey) for (?:invalid user )?(.*) from (\S+) port \d+ ssh2/;
const HTTP = /^(\S+) .*?"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS) (\S+)[^"]*" (\d{3})/;
const ORDER = { 'CRÍTICA': 0, 'ALTA': 1, 'MEDIA': 2 };
const decode = s => { try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return s; } };

// Respuesta 2xx: el ataque pudo funcionar. Cualquier otra: intento.
export function analyzeLog(text, threshold = 5) {
  const alerts = [], ssh = new Map(), events = new Map();
  let read = 0;
  const count = ip => events.set(ip, (events.get(ip) ?? 0) + 1);
  text.split('\n').forEach((line, i) => {
    const a = line.match(SSH);
    if (a) {
      const [, result, user, ip] = a;
      read++; count(ip);
      const d = ssh.get(ip) ?? { fails: 0, users: new Set(), got: null, line: i + 1 };
      if (result === 'Failed') { d.fails++; d.users.add(user); }
      else if (d.fails >= threshold) { d.got = user; d.line = i + 1; }
      ssh.set(ip, d);
      return;
    }
    const w = line.match(HTTP);
    if (!w) return;
    const [, ip, path, status] = w;
    read++; count(ip);
    const clean = decode(decode(path));
    for (const [type, re, mitre, tip] of WEB) if (re.test(clean))
      alerts.push({ sev: status.startsWith('2') ? 'ALTA' : 'MEDIA', ip, type, mitre, tip, line: i + 1, detail: `${path} → HTTP ${status}` });
  });
  for (const [ip, d] of ssh) if (d.fails >= threshold) alerts.push({
    sev: d.got ? 'CRÍTICA' : 'MEDIA', ip, type: 'Fuerza bruta SSH', mitre: 'T1110', line: d.line,
    detail: `${d.fails} fallos (${[...d.users].join(', ')})` + (d.got ? ` y acceso como ${d.got}` : ''),
    tip: d.got ? 'Aísla el equipo, cambia credenciales y revisa la sesión.' : 'Usa claves SSH y limita intentos con fail2ban.' });
  alerts.sort((x, y) => ORDER[x.sev] - ORDER[y.sev] || x.line - y.line);
  return { alerts, read, top: [...events].sort((x, y) => y[1] - x[1]).slice(0, 5) };
}

export function toCsv(alerts) {
  // El apóstrofo evita que una celda se ejecute como fórmula en Excel
  const cell = v => { const s = String(v); return `"${(/^[=+\-@\t\r]/.test(s) ? "'" + s : s).replace(/"/g, '""')}"`; };
  const keys = ['sev', 'ip', 'type', 'mitre', 'line', 'detail'];
  return [keys, ...alerts.map(a => keys.map(k => a[k]))].map(r => r.map(cell).join(',')).join('\n');
}
