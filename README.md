# API Shield

Inline runtime API security gateway (Node.js + Express). Every request passes through one
pipeline before it can reach the protected backend.

```
Client -> Pre-processing -> Rate limit -> Authentication -> Threat detection
       -> Behavior state -> Policy decision -> ALLOW/MONITOR: forward | BLOCK 403 | THROTTLE 429
                                                   \-> Audit log (every request)
```

## Status by architecture-document batch

| Batch (pages) | Scope | State |
|---|---|---|
| 1-2 | Components table + main workflow flowchart: gateway, pre-processing, rate limiting, API key/JWT auth, threat detection, IP/behavior monitor, policy decision, block/throttle/forward, audit event | Done, tested |
| 3-4 | Detailed 12-step workflow, brute-force scenario, data-flow tables, PostgreSQL audit store, tech stack | Done, tested |
| 5 | High-level architecture, React dashboard | Done, tested |

## Run it

```bash
npm install
cp .env.example .env            # set JWT_SECRET and your SMTP settings
npm run dashboard:build         # compile the React security dashboard
npm run key:create -- my-client read,write 30   # prints the API key once
npm run backend                 # demo protected backend on 127.0.0.1:4000
npm start                       # gateway on :3000

curl -H "x-api-key: <key>" localhost:3000/api/v1/users
```

For a local containerized demo, run `docker compose up -d --build` and open
`http://localhost:3000`. The demo upstream is only reachable on the Compose network.
Set a unique `JWT_SECRET` and a `POSTGRES_PASSWORD` in `.env` before starting Compose.
The Compose stack starts PostgreSQL and configures the gateway to use it. Use
`docker compose down` to stop the stack.

### Dashboard accounts and database

Open `http://localhost:3000/signup` to create an account. Signup validates email syntax,
rejects domains in `config/disposable-email-domains.txt`, and sends a one-time email code.
The code is the deliverability check: signup does not depend on external DNS/MX lookups,
and the account is not verified until the code is entered. Each verified account is the owner of its own workspace;
signup remains available for separate users. An unverified signup can be submitted again
to send a replacement code and continue to verification.

`DATABASE_URL` enables PostgreSQL persistence for users, OTP records, dashboard sessions'
token versions, management data, security events, scans, and scan test results. Without
PostgreSQL, verified accounts remain in the configured account file while telemetry and
scan history are stored in the local SQLite database at `LOCAL_DATABASE_FILE`
(default `config/api-shield.sqlite`). Both stores use the account's stable ID, so history
survives logout and server restarts and is visible only to that account. Keep the SQLite
file on persistent storage when deploying to a host with an ephemeral filesystem.

### Configure SMTP

Set all five SMTP values in `.env`: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`,
and `MAIL_FROM`. API Shield uses Nodemailer over standard SMTP; free-tier services such
as Brevo, Resend, or a Gmail account with an App Password can be used. For Gmail, enable
2-Step Verification and create an App Password; use `smtp.gmail.com` on port `587` (STARTTLS)
or `465` (TLS). For Brevo or Resend, use the SMTP host, port, username, and SMTP key shown
in that provider's SMTP settings. Never put SMTP credentials in source control.

During development only, if no SMTP values are set, OTPs are printed to the server console
with a warning. Production startup requires complete SMTP settings and does not fall back
to console delivery. Verification and password-reset codes expire after 10 minutes; codes
are single-use and stored as keyed hashes. Dashboard sessions use HttpOnly, SameSite cookies
and Secure cookies in production.

Generate a JWT secret with
`node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"` and
store it only in `.env`. `JWT_EXPIRES_IN` controls dashboard session duration (default `1d`).

### URL-based API assessments

Open **API Scans** to review this workspace's scan history or submit a target URL. Opening
the dashboard only reads scan statistics and history; it never starts a scan. A scan is
created only when the user enters an `http://` or `https://` URL, checks the authorization
confirmation, and clicks **Start Scan**. The checks are read-only: an HTTP GET observes the
target response and headers, and an OPTIONS request checks CORS and advertised methods.
No exploit payloads or state-changing requests are sent.

The scanner resolves every hostname and rejects a target if any resolved address is
loopback, private, link-local (including metadata addresses), or unspecified. DNS results
are pinned to each request to prevent a second lookup from changing the destination.
Redirects are followed manually, with the same checks repeated at each hop and a maximum
of three redirects. Each HTTP request times out after 8 seconds and response bodies are
limited to 64 KiB. At most one scan per workspace runs at a time; each workspace can start
five scans per 15 minutes. Keep `ALLOW_PRIVATE_SCAN_TARGETS=false`; setting it to `true`
is allowed only for local demos with a loopback `APP_URL`; API Shield refuses it otherwise
and in production.

Each scan has its own `security_scans` record and `security_scan_results` rows linked to
the authenticated workspace owner. Scan APIs take the user ID from the verified session;
changing a scan ID cannot expose another user's report. Checks are reported as `Passed`,
`Failed`, `Vulnerability Detected`, `Not Tested`, or `Error`; only an executed observation
can produce Passed or Failed. Failed network checks remain Error, and unexecuted checks
remain Not Tested.

**Assessment score:** start at 100 and subtract 40 for each Critical finding, 30 for each
High finding, 15 for each Medium finding, and 5 for each Low finding; clamp the result to
0–100. The implemented checks currently report High for HTTP instead of HTTPS, Medium for
an exposed CORS origin or missing Content-Security-Policy, and Low for missing
`X-Content-Type-Options`, frame protection, or HTTPS HSTS. A secure API count uses the
latest completed scan per distinct target and includes it only when that scan has no
configured findings. Dashboard scan totals and findings are based only on persisted scans.

Leave `REDIS_URL` empty to use an in-memory store (development only, single process).
Memurai (Windows) uses the same `redis://127.0.0.1:6379` URL.

## Layout

```
src/app.js                 pipeline wiring (order = flowchart order)
src/middleware/            preprocess, rateLimit, authenticate, threatDetection,
                           behaviorCheck, policyDecision, enforce
src/policy/decisionEngine.js   pure function: results -> ALLOW | MONITOR | THROTTLE | BLOCK
src/threat/{rules,engine}.js   weighted SQLi / XSS / traversal / malformed-JSON rules
src/services/              stores, behaviorMonitor, auditLogger
src/middleware/dashboardAuth.js email OTP, password flows, and dashboard sessions
src/proxy/forward.js       forwards approved requests to the backend
backend-demo/server.js     sample protected backend
tests/                     node:test suites
```

## Behavior worth knowing

- **Risk scoring:** `min(100, 0.6R + 0.4B)`, where `R` is the matched rule points capped at 100
  and `B` is the behavior score. Any matched Critical rule raises the score to at least 85;
  XSS rules are High severity. Scores 30-59 are MONITOR, 60-79 THROTTLE, and 80+ BLOCK.
  Decision precedence is BLOCK > THROTTLE > MONITOR > ALLOW; authentication failures return 403.
- **Throttling:** a risk-based THROTTLE stores a five-minute service/client flag. While flagged,
  the client may make 10 requests per minute; excess requests return 429 with `Retry-After`.
- **Endpoint rate limits:** API requests using GET, POST, PUT, or DELETE are counted per client IP
  and endpoint in a sliding window. Configure `RATE_LIMIT_ENDPOINT_MAX` and
  `RATE_LIMIT_WINDOW_MS`; the endpoint limit defaults to `RATE_LIMIT_IP_MAX`.
- **Threat detection:** URL and body data, including query parameter names and values, are
  URL-decoded, lower-cased, comment-stripped and JSON-unescaped before matching. Tune rule points
  in `src/threat/rules.js`.
- **Brute force:** 5 credential failures within 10 s flags the IP for 60 s (all routes blocked).
  Failures = rejected credentials at the gateway, or backend 401/403 on `authFailurePaths`.
  Endpoint scanning: 15 backend 404s in 30 s.
- **Redis outage:** rate limiting and IP state fail open (API stays up, error logged); stateless
  checks (auth and risk scoring) still run.
- **Secrets:** API keys are stored as SHA-256 hashes; raw keys/tokens never reach Redis or logs.
- **Client IP:** `X-Forwarded-For` is ignored unless `TRUST_PROXY=true`. Only enable it behind
  a proxy you control, otherwise attackers can spoof IPs and dodge limits and bans.
- **Isolation:** bind or firewall the backend so only the gateway can reach it.

## Tests

```bash
npm test
docker compose up -d redis
npm run test:redis                                # integration tests against Compose Redis
npm run test:api-shield                           # isolated gateway integration tests
```

The Redis integration suite connects to `redis://127.0.0.1:6380` by default. The
Compose service maps host port 6380 to Redis's container port 6379 to avoid collisions
with local Redis or Memurai installations. Override `REDIS_URL` when needed.

`test:api-shield` requires a disposable PostgreSQL database whose name contains `_test`
and a dedicated Redis database with index 1 or higher, both reachable only on loopback.
Set `API_SHIELD_TEST_DATABASE_URL` and `API_SHIELD_TEST_REDIS_URL` for those services
before running it. The suite rejects non-loopback or non-test database settings, uses
per-test Redis key prefixes, and removes only those prefixed test keys.
