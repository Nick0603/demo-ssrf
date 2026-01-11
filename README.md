# SSRF (Server-Side Request Forgery) Teaching Examples

## Overview
- What is SSRF: Server-Side Request Forgery is an attack where an attacker tricks a server-side application into making HTTP requests to an attacker-controlled or otherwise sensitive internal/external resource, potentially exposing internal services, metadata endpoints, or other sensitive data.
- Common root cause: Servers accept user-supplied URLs and fetch them without validating hostname, IP, scheme, or response types.
- Impact example: An attacker may cause the server to request `http://localhost:PORT/internal` and leak sensitive data from internal services.

## Example files
- [package.json](package.json)
- [ssrf-vulnerable.js](ssrf-vulnerable.js) — vulnerable example (forwards `url` parameter without validation)
- [ssrf-mitigated.js](ssrf-mitigated.js) — mitigated example (validates scheme, resolves IPs and rejects private/loopback addresses)

## Running the examples
1. Install dependencies:

```bash
cd /Users/nick/code/learn-ssrf
npm install
```

2. Start the vulnerable example (port 3000):

```bash
npm run start:vuln
```

3. In another terminal test SSRF succeeds (returns internal secret):

```bash
curl "http://localhost:3000/fetch?url=http://localhost:3000/internal"
```

4. Start the mitigated example (port 3001):

```bash
npm run start:mitigated
```

5. In another terminal test; the request should be blocked (HTTP 403):

```bash
curl -i "http://localhost:3001/fetch?url=http://localhost:3001/internal"
```

## Mitigation recommendations (teaching points)
- Prefer an allowlist (only allow specific, trusted hosts/domains).
- Validate schemes (only allow `http`/`https`).
- Resolve hostnames and ensure resolved IPs are not in private/loopback ranges.
- Restrict allowed ports, response size, and request timeouts.
- Where possible, avoid allowing arbitrary server-side fetches; provide a limited proxy API instead.

## Exercises
- Add a hostname allowlist to `ssrf-mitigated.js` to only permit specific domains.
- Add DNS-over-HTTPS caching or protections to reduce DNS rebinding risks.

## Redirect (302) demonstration

This project also includes two redirect demos to show redirect-following risks and a safe handling approach:

- `ssrf-redirect-vuln.js`: vulnerable example that follows 3xx redirects and returns the final URL (can obtain `/internal`).
- `ssrf-redirect-safe.js`: safe example that does not follow redirects; it inspects the `Location` header, resolves the hostname, and rejects redirects that resolve to private/loopback IPs.

Start and test:

```bash
npm run start:redirect:vuln
# in another terminal
curl "http://localhost:3002/final-url?url=http://localhost:3002/redirect-to-internal"

npm run start:redirect:safe
# in another terminal (should be blocked)
curl -i "http://localhost:3003/final-url?url=http://localhost:3003/redirect-to-internal"
```

Teaching note: Do not automatically follow redirects from untrusted sources in production. If you must handle redirects, validate the `Location` host/IP and scheme, use an allowlist, and apply rate-limiting.

