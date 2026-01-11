const express = require('express');
const app = express();
// Basic demonstration: server accepts a `url` parameter and performs a request to it.
// This is an SSRF-prone implementation (no validation).
// NOTE: This example uses the global `fetch` API (Node.js 18+). A timeout is implemented via AbortController.
function fetchWithTimeout(url, opts = {}, timeout = 5000) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeout);
  return fetch(url, { signal: controller.signal, ...opts })
    .finally(() => clearTimeout(id));
}

app.get('/fetch', async (req, res) => {
  const target = req.query.url;
  if (!target) return res.status(400).send('missing url parameter');

  try {
    const r = await fetchWithTimeout(target, { method: 'GET', redirect: 'follow' }, 5000);
    const text = await r.text();
    res.type('text').send(text);
  } catch (err) {
    res.status(500).send(String(err.message || err));
  }
});

// Simulated internal/protected resource
app.get('/internal', (req, res) => {
  res.send('SECRET_TOKEN=super-secret-value-123');
});

// Demo public endpoint that redirects to an internal route
app.get('/redirect-to-internal', (req, res) => {
  res.redirect('/internal');
});

// Redirect to loopback IP (simulates an external site returning 302 to 127.0.0.1)
app.get('/redirect-to-loopback', (req, res) => {
  res.redirect('http://127.0.0.1/internal');
});

app.listen(3000, () => {
  console.log('Vulnerable SSRF demo server running on http://localhost:3000');
  console.log('Try: http://localhost:3000/fetch?url=http://localhost:3000/internal');
});
