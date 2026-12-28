// Suffixes under which people register names directly. Deliberately short: a miss only
// means the domain-age lookup returns no data, not a wrong verdict on the URL itself.
const TWO_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.jp', 'co.kr',
  'co.in', 'co.za', 'com.br', 'com.cn', 'com.mx', 'com.tr', 'com.sg', 'com.hk', 'com.tw'
]);

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;
const PRIVATE_IPV4 = /^(0|10|127)\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2\d|3[01])\./;
const MAX_URL_LENGTH = 2048;

// Returns a URL that is safe to forward to a third party, or null. Credentials and
// fragments are dropped, and internal hosts are refused so they never leave the backend.
export function parsePublicUrl(raw) {
  if (typeof raw !== 'string' || raw.length > MAX_URL_LENGTH) return null;
  let url;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  const host = url.hostname;
  if (!host.includes('.') || /\.(local|internal|localhost)$/.test(host) || PRIVATE_IPV4.test(host)) return null;
  url.username = '';
  url.password = '';
  url.hash = '';
  return url;
}

export function registrableDomain(hostname) {
  if (IPV4.test(hostname)) return null;
  const parts = hostname.split('.').filter(Boolean);
  const size = TWO_PART_SUFFIXES.has(parts.slice(-2).join('.')) ? 3 : 2;
  return parts.length >= size ? parts.slice(-size).join('.') : null;
}
