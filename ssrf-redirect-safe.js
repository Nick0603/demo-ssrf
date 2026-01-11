const express = require('express');
const dns = require('dns').promises;
const net = require('net');
const { URL } = require('url');
const app = express();

function isPrivateIp(ip) {
  if (!net.isIP(ip)) return false;
  if (net.isIP(ip) === 4) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 10) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    return false;
  }
  if (ip === '::1') return true;
  const lower = ip.toLowerCase();
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true;
  if (lower.startsWith('fe80')) return true;
  return false;
}

async function resolveAndCheck(hostname) {
  try {
    const addrs = await dns.lookup(hostname, { all: true });
    return addrs.every(a => !isPrivateIp(a.address));
  } catch (err) {
    return false;
  }
}

// Safe demo: do not automatically follow redirects; check Location host/IP before trusting it.
function fetchWithTimeout(url, opts = {}, timeout = 5000) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeout);
  return fetch(url, { signal: controller.signal, ...opts })
    .finally(() => clearTimeout(id));
}

app.get('/final-url', async (req, res) => {
  const target = req.query.url;
  if (!target) return res.status(400).send('missing url parameter');

  try {
    // Request with no automatic redirect following so we can inspect Location header
    const r = await fetchWithTimeout(target, { method: 'GET', redirect: 'manual' }, 5000);
    const loc = r.headers.get('location');
    if (!loc) return res.status(200).json({ finalUrl: null, note: 'no redirect' });

    const final = new URL(loc, target);
    if (!['http:', 'https:'].includes(final.protocol)) return res.status(400).send('invalid protocol');

    const ok = await resolveAndCheck(final.hostname);
    if (!ok) return res.status(403).send('redirect target resolves to private/loopback IP');

    // Optional whitelist check (e.g., only allow specific hosts)
    // const ALLOWED = new Set(['example.com']); if (!ALLOWED.has(final.hostname)) return res.status(403).send('not allowed');

    res.json({ finalUrl: final.toString() });
  } catch (err) {
    return res.status(500).send(String(err.message || err));
  }
});

// Provide a protected resource and redirect endpoint for demonstration
app.get('/redirect-to-internal', (req, res) => {
  res.redirect('/internal');
});
app.get('/internal', (req, res) => {
  res.send('SECRET_TOKEN=super-secret-value-123');
});

app.listen(3003, () => {
  console.log('Safe redirect demo running on http://localhost:3003');
  console.log('Try: http://localhost:3003/final-url?url=http://localhost:3003/redirect-to-internal (should be blocked)');
});
