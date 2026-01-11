const express = require('express');
const app = express();

// Vulnerable redirect-following demo: automatically follows 3xx redirects and returns final URL
// Uses global `fetch` (Node 18+) and a timeout helper.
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
    // fetch follows redirects by default; response.url holds the final URL
    const r = await fetchWithTimeout(target, { method: 'GET', redirect: 'follow' }, 5000);
    const finalUrl = r.url || target;
    res.json({ finalUrl });
  } catch (err) {
    res.status(500).send(String(err.message || err));
  }
});

// Demo public endpoint that redirects to an internal route
app.get('/redirect-to-internal', (req, res) => {
  res.redirect('/internal');
});

// Protected resource (secret)
app.get('/internal', (req, res) => {
  res.send('SECRET_TOKEN=super-secret-value-123');
});

app.listen(3002, () => {
  console.log('Vulnerable redirect demo running on http://localhost:3002');
  console.log('Try: http://localhost:3002/final-url?url=http://localhost:3002/redirect-to-internal');
});
