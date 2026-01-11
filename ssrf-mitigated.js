const express = require('express');
const dns = require('dns').promises;
const net = require('net');
const { URL } = require('url');
const app = express();
// Simple private IP range check (IPv4 / IPv6)
function isPrivateIp(ip) {
  if (!net.isIP(ip)) return false;
  if (net.isIP(ip) === 4) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    // 10.0.0.0/8
    if (a === 10) return true;
    // 172.16.0.0/12 -> 172.16.0.0 - 172.31.255.255
    if (a === 172 && b >= 16 && b <= 31) return true;
    // 192.168.0.0/16
    if (a === 192 && b === 168) return true;
    // loopback
    if (a === 127) return true;
    // link-local
    if (a === 169 && b === 254) return true;
    return false;
  }
  // IPv6 checks: loopback ::1, unique local fc00::/7, link-local fe80::/10
  if (ip === '::1') return true;
  const lower = ip.toLowerCase();
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true;
  if (lower.startsWith('fe80')) return true;
  return false;
}

async function isHostAllowed(targetUrl) {
  try {
    const url = new URL(targetUrl);
    if (!['http:', 'https:'].includes(url.protocol)) return false;

    // Optional whitelist: uncomment to only allow specific hostnames
    // const ALLOWED_HOSTNAMES = new Set(['api.example.com']);
    // if (!ALLOWED_HOSTNAMES.has(url.hostname)) return false;

    // Resolve all IPs and check they are not private/loopback
    const addrs = await dns.lookup(url.hostname, { all: true });
    for (const a of addrs) {
      if (isPrivateIp(a.address)) return false;
    }

    return true;
  } catch (err) {
    return false;
  }
}

app.get('/fetch', async (req, res) => {
  const target = req.query.url;
  if (!target) return res.status(400).send('missing url parameter');
  // Initial check: ensure the request URL's host does not resolve to private/loopback
  const allowed = await isHostAllowed(target);
  if (!allowed) return res.status(403).send('requested URL is blocked by server policy');

  // Do not follow redirects automatically. For each hop, resolve and validate the hostname/IP.
  function fetchWithTimeout(url, opts = {}, timeout = 5000) {
    const controller = new AbortController();
    const id = setTimeout(() => controller.abort(), timeout);
    return fetch(url, { signal: controller.signal, ...opts })
      .finally(() => clearTimeout(id));
  }

  async function fetchWithRedirectChecks(startUrl, maxHops = 5) {
    let current = startUrl;
    for (let i = 0; i < maxHops; i++) {
      const urlObj = new URL(current);
      if (!['http:', 'https:'].includes(urlObj.protocol)) throw new Error('invalid protocol');

      // Resolve hostname and ensure it does not point to private/loopback IP
      const addrs = await dns.lookup(urlObj.hostname, { all: true });
      for (const a of addrs) {
        if (isPrivateIp(a.address)) throw new Error('target resolves to private/loopback IP');
      }

      // Request with no automatic redirect following so we can inspect Location header
      const r = await fetchWithTimeout(current, { method: 'GET', redirect: 'manual' }, 5000);
      // 2xx response: return body
      if (r.status >= 200 && r.status < 300) {
        const text = await r.text();
        return { status: r.status, data: text, finalUrl: current, headers: r.headers };
      }

      // 3xx: inspect Location header and continue after validation
      if (r.status >= 300 && r.status < 400) {
        const loc = r.headers.get('location');
        if (!loc) throw new Error('redirect response missing Location');
        const next = new URL(loc, current).toString();
        current = next;
        continue;
      }

      throw new Error('unexpected response status: ' + r.status);
    }
    throw new Error('too many redirects');
  }

  try {
    const result = await fetchWithRedirectChecks(target);
    if (result.status >= 200 && result.status < 300) {
      return res.type('text').send(result.data);
    }
    // 預期上面會 return，若到此表示未知狀態
    return res.status(500).send('unexpected response');
  } catch (err) {
    return res.status(500).send(String(err.message || err));
  }
});

// Internal route used to demonstrate protected internal resource
app.get('/internal', (req, res) => {
  res.send('SECRET_TOKEN=super-secret-value-123');
});
// Redirects to internal route (for demonstration/testing)
app.get('/redirect-to-internal', (req, res) => {
  res.redirect('/internal');
});
// Simulate an external response that redirects to loopback (127.0.0.1)
app.get('/redirect-to-loopback', (req, res) => {
  res.redirect('http://127.0.0.1/internal');
});

app.listen(3001, () => {
  console.log('Mitigated SSRF demo server running on http://localhost:3001');
  console.log('Try: http://localhost:3001/fetch?url=http://localhost:3001/internal (should be blocked)');
});
