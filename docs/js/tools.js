const toInt = ip => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);
const toIp = n => [24, 16, 8, 0].map(s => (n >>> s) & 255).join('.');

export function subnet(cidr) {
  const m = cidr.trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
  if (!m || m[1].split('.').some(o => o > 255) || m[2] > 32) return null;
  const bits = Number(m[2]);
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  const net = (toInt(m[1]) & mask) >>> 0;
  const bcast = (net | (~mask >>> 0)) >>> 0;
  const small = bits >= 31;
  return {
    red: toIp(net), mascara: toIp(mask), broadcast: toIp(bcast),
    primera: toIp(small ? net : net + 1), ultima: toIp(small ? bcast : bcast - 1),
    hosts: small ? 2 ** (32 - bits) : 2 ** (32 - bits) - 2,
  };
}

export function password(length = 20) {
  const chars = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#%+-=?';
  const limit = 256 - (256 % chars.length);
  const size = Math.min(Math.max(Math.trunc(length) || 20, 8), 64);
  let out = '';
  while (out.length < size) {
    const [b] = crypto.getRandomValues(new Uint8Array(1));
    if (b < limit) out += chars[b % chars.length];
  }
  return out;
}

export async function sha256(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}

export function decodeJwt(token) {
  const parts = token.trim().split('.');
  if (parts.length !== 3) return null;
  try {
    const dec = p => JSON.parse(new TextDecoder().decode(
      Uint8Array.from(atob(p.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))));
    return { header: dec(parts[0]), payload: dec(parts[1]) };
  } catch { return null; }
}
