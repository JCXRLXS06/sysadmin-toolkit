const WEB = {
  'Inyección SQL': /union\s+(all\s+)?select|'\s*or\s+'?\d+'?\s*=\s*'?\d|information_schema|sleep\(\d/i,
  'XSS': /<script|javascript:|onerror\s*=/i,
  'Path traversal': /\.\.\/|\/etc\/passwd/i,
  'Ficheros sensibles': /\/\.env\b|\/\.git\/|\/wp-config\.php/i,
};
const decode = s => { try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return s; } };

export function analyzeLog(text, threshold = 5) {
  const out = [], ssh = new Map();
  for (const line of text.split('\n')) {
    const a = line.match(/sshd(?:-session)?\[\d+\]: (Failed|Accepted) (?:password|publickey) for (?:invalid user )?(.*) from (\S+) port \d+ ssh2/);
    if (a) {
      const d = ssh.get(a[3]) ?? { fails: 0, user: null };
      if (a[1] === 'Failed') d.fails++; else if (d.fails >= threshold) d.user = a[2];
      ssh.set(a[3], d);
      continue;
    }
    const w = line.match(/^(\S+) .*?"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS) (\S+)/);
    if (w) for (const [type, re] of Object.entries(WEB))
      if (re.test(decode(decode(w[2])))) out.push({ sev: 'ALTA', ip: w[1], type, detail: w[2] });
  }
  for (const [ip, d] of ssh) if (d.fails >= threshold) out.push({
    sev: d.user ? 'CRÍTICA' : 'MEDIA', ip, type: 'Fuerza bruta SSH',
    detail: `${d.fails} fallos` + (d.user ? `, ACCESO como ${d.user}` : '') });
  return out;
}
