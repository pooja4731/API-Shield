# API Shield — QA & Security Test Report (Post-Fix Verification)

**Audit & Verification Date:** 2026-11-25  
**Scope:** Applied ONLY Fixes 1–5 (Tests 4, 9, 10, 13, and 20) + 5 regression tests in `tests/`.  
**Untouched as promised:** `src/threat/rules.js`, `src/dashboard.js`, and `tests/*.test.js`.  
**Running Services:**
- Gateway (`:3000`): PID `26684`, started `2026-11-25 14:03:26`
- Protected Backend (`127.0.0.1:4000`): PID `22004`, started `2026-11-25 14:03:22`
- Memurai (`127.0.0.1:6379`): `Running`
- PostgreSQL 18 (`127.0.0.1:5432`): `Running` (`DATABASE_URL` absent in `.env`)

---

## 1. Before / After Table for Fixed Tests (Tests 4, 9, 10, 13, 20)

| # | Test | Before Fix | After Fix | Fix Applied | Evidence (After Fix) |
|---|---|---|---|---|---|
| 4 | Valid key with no permission (`RO` key on `POST /api/v1/orders`) | **FAIL** (`401 {"requestId":"..."}`, also incremented brute-force counter) | **PASS** (`403`) | `src/policy/decisionEngine.js`, `src/middleware/enforce.js` | `POST /api/v1/orders` w/ RO key -> `403 {"error":"forbidden",...}`; missing key -> `401 {"error":"unauthorized",...}`; 6 RO write rejections did NOT ban IP (7th RW GET -> `200`) |
| 9 | `UN/**/ION SELECT` SQLi obfuscation | **FAIL** (`200` bypassed) | **PASS** (`403`) | `src/threat/engine.js` (`normalize()` + `inspect()`) | `GET /api/v1/users?q=1%20UN/**/ION%20SELECT%20password` -> `403`; `POST` body `UN/**/ION SELECT` -> `403`; `%27%20OR%201%3D1`, `%2527%2520OR%25201%253D1`, `uNiOn SeLeCt` all `403` |
| 10 | SQLi inside HTTP headers (`X-Custom-Header`) | **FAIL** (`200` bypassed) | **PASS** (`403`) | `src/threat/engine.js` (`headerText()` + `SKIP_HEADERS`) | `X-Custom-Header: ' OR 1=1 --` -> `403`; normal browser `User-Agent` & `Cookie` -> `200` |
| 13 | Malformed JSON body | **FAIL** (`403 forbidden`) | **PASS** (`400`) | `src/policy/decisionEngine.js`, `src/middleware/enforce.js` | `POST` `{"broken": ` -> `400 {"error":"bad_request","message":"Malformed JSON request body.",...}`; malformed JSON + `' OR 1=1 --` -> `403`; logged with `ruleId: 'MALFORMED_JSON'`, `httpStatus: 400` |
| 20 | Direct request to backend port (`127.0.0.1:4000`) | **FAIL** (`200 OK`) | **PASS** (`403`) | `src/config.js`, `src/proxy/forward.js`, `backend-demo/server.js`, `.env`, `.env.example` | Direct `curl.exe` to `127.0.0.1:4000/api/v1/users` & `/health` & forged header -> `403 {"error":"direct_access_forbidden"}`; via `:3000` -> `200` |

---

## 2. Full 25-Test Results + Regression Tests (Post-Fix Run)

Executed via `npm --prefix tests test` (`2 suites passed, 25 Jest tests passed`) and `npm --prefix tests run bench`:

| # | Test | Expected | Actual | PASS/FAIL | Evidence |
|---|---|---|---|---|---|
| 1 | Valid key + normal request | 200, reaches backend | 200, `backend.hits.total` +1; live `:3000` -> `:4000` w/ JWT -> 200 | **PASS** | `res.status === 200`, `res.body[0].name === 'Asha'` |
| 2 | Missing key / wrong key / expired token | 401 | 401 on missing key, wrong key, expired JWT, expired key | **PASS** | `missing.status === 401`, `body.error === 'unauthorized'` |
| 3 | Tampered JWT & `alg:none` JWT | 401 | 401 on both | **PASS** | `rTampered.status === 401`, `rAlgNone.status === 401` |
| 4 | Valid key but no permission | 403 | 403 `forbidden` | **PASS** | `res.status === 403`, `res.body.error === 'forbidden'` |
| 5 | 101 requests in 1 minute (limit 100) | 101st gets 429 + `Retry-After` | 1–100 -> 200; 101st -> 429 + `Retry-After >= 1` | **PASS** | `res101.status === 429`, `retry-after >= 1` |
| 6 | After the window resets | 200 again | 200 after 61s window expiry | **PASS** | `afterReset.status === 200` |
| 7 | Burst at window edge (59th & 61st second) | Report fixed vs sliding window | True sliding window: 60/60 ok at `:59s`; 40/60 ok, 20/60 `429` at `:01s` | **PASS** | `Burst1@59s ok=60/60, Burst2@61s ok=40/60, throttled=20/60` |
| 8 | `' OR 1=1 --` and `UNION SELECT` | Blocked | Both returned 403 | **PASS** | `r1.status === 403`, `r2.status === 403` |
| 9 | `%27%20OR%201%3D1`, double-encoded, `uNiOn SeLeCt`, `UN/**/ION` | Blocked | All 4 variants returned 403 | **PASS** | `rSingle/rDouble/rCase/rSplitComment` all `403` |
| 10 | SQLi in nested JSON body, header, query string | Blocked | All 3 vectors returned 403 | **PASS** | `rBody/rQuery/rHeader` all `403` |
| 11 | False positives: `"O'Brien"` & `"select the union rep"` | Must NOT be blocked | Allowed (`201` POST, `200` GET) | **PASS** | `r1.status === 201`, `r2.status === 200` |
| 12 | `<script>alert(1)</script>` | Blocked | 403 in query and JSON body | **PASS** | `rQuery.status === 403`, `rBody.status === 403` |
| 13 | Malformed JSON | 400 | 400 `bad_request` | **PASS** | `res.status === 400`, `res.body.error === 'bad_request'` |
| 14 | 10 MB body | 413 | 413 `payload_too_large` | **PASS** | `res.status === 413`, `res.json.error === 'payload_too_large'` |
| 15 | 6 wrong logins within 10s | IP blocked, next 403/429 | Attempts 1–5 -> 401; 6th -> 403 | **PASS** | `[ 401, 401, 401, 401, 401, 403 ]` |
| 16 | IP A blocked, correct login from IP B | Works | Login from `::1` returned 200 + JWT | **PASS** | `ipB.status === 200` |
| 17 | After block TTL expires | IP unblocked | After 61s (`banMs: 60000`), `127.0.0.1` returned 200 | **PASS** | `afterBan.status === 200` |
| 18 | Fake `X-Forwarded-For` header | Spoofing fails | Spoofed `198.51.100.77` still blocked as `127.0.0.1` (403) | **PASS** | `spoofed.status === 403` |
| 19 | Redis stopped, then send requests | Report fail-open/closed | Fail-open for rate-limit & behavior (`200`), auth (`401`) & threat (`403`) still enforce; recovered on restore | **PASS** | `{ validStatus: 200, sqliStatus: 403, unauthStatus: 401 }` |
| 20 | Direct curl to backend port bypassing gateway | Must fail | `curl.exe` to `127.0.0.1:4000/api/v1/users` returned 403 | **PASS** | `HTTP/1.1 403 Forbidden`, `direct_access_forbidden` |
| 21 | 1000 parallel requests | Counters exact, no race | `ipMax=100`: `100` x `200`, `900` x `429`, Redis `ZCARD=100` | **PASS** | `200=100, 429=900, Redis ZCARD=100` |
| 22 | Postgres audit log: blocked logged, secrets redacted | Logged, secrets redacted | Live Postgres blocked (`DATABASE_URL` absent / auth failed); `AuditLogger` sink logs blocked requests & omits secrets | **COULD NOT RUN (Postgres)** | File/memory `AuditLogger`: `blocked >= 2`, zero secret leaks |
| 23 | Postgres stopped | Client responses unaffected | Unreachable Postgres (`127.0.0.1:59998`) logged DB errors async; client received `200`/`403`/`401` | **PASS** | `{ okStatus: 200, blockStatus: 403, unauthStatus: 401 }` |
| 24 | Latency (`p50`/`p95`/`p99`, throughput, overhead) | Measure & report overhead | Direct `0.40/0.93/1.83 ms` (`18,458.4 req/s`); Gateway `4.27/10.05/24.87 ms` (`1,906.8 req/s`) | **PASS** | See Section 3 Latency Table |
| 25 | Dashboard opened without login | Access denied | `/shield/api/{metrics,events,stream}` return `403`; `/dashboard` returns static login UI (`200`) | **PASS** | `metrics/events/stream === 403` |
| R1 | Fix 1 regression: RO key `403` + 6 `INSUFFICIENT_SCOPE` do not ban IP | 403, 7th RW request 200 | 6 RO POSTs -> `403`; 7th RW GET -> `200` | **PASS** | `security.spec.js` `Regression Fix 1` |
| R2 | Fix 2 regression: `UN/**/ION SELECT` in query & body | Blocked (`403`) | `403` in query and body | **PASS** | `security.spec.js` `Regression Fix 2` |
| R3 | Fix 3 regression: SQLi in `X-Custom-Header`, benign `User-Agent` & `Cookie` | `403` / `200` | Header SQLi `403`, browser `User-Agent`/`Cookie` `200` | **PASS** | `security.spec.js` `Regression Fix 3` |
| R4 | Fix 4 regression: Malformed JSON `400`, malformed JSON + SQLi `403`, logged | `400` / `403` | `400` (`MALFORMED_JSON` logged), `403` w/ SQLi | **PASS** | `security.spec.js` `Regression Fix 4` |
| R5 | Fix 5 regression: Direct `:4000` (incl. `/health` & forged header) `403`, `:3000` `200` | `403` / `200` | `:4000` `/api/v1/users`, `/health`, forged -> `403`; `:3000` -> `200` | **PASS** | `security.spec.js` `Regression Fix 5` |

### Note on Existing `npm test` (`tests/*.test.js`)
When running `npm test` (`node --test "tests/**/*.test.js"`):
- Fix 1 **fixed** the previously failing `read-only key cannot write (scope check)` test in `tests/gateway.test.js:43`.
- Fix 4 intentionally changed Malformed JSON from `403` to `400`, which causes `tests/gateway.test.js:105` (`blocks malformed JSON`, asserting `403`) to fail (`400 !== 403`). As instructed, `tests/*.test.js` was **not** modified.

---

## 3. Post-Fix Latency Table (Test 24 — `autocannon`, 10 connections, 5s)

| Metric | Direct (`127.0.0.1:4000`, w/ secret) | Via API Shield Gateway | Overhead |
|---|---:|---:|---:|
| Total Requests (5s) | 92,286 (`2xx`: 92,286) | 9,534 (`2xx`: 9,534) | -82,752 |
| Throughput | 18,458.41 req/s | 1,906.80 req/s | -89.7% |
| Avg Latency | 0.08 ms | 4.76 ms | **+4.68 ms** |
| p50 Latency | 0.40 ms | 4.27 ms | **+3.87 ms** |
| p95 Latency | 0.93 ms | 10.05 ms | **+9.12 ms** |
| p99 Latency | 1.83 ms | 24.87 ms | **+23.04 ms** |

---

## 4. Modified & Added Files

- **Modified (Fixes 1–5):**
  - `src/policy/decisionEngine.js`
  - `src/middleware/enforce.js`
  - `src/threat/engine.js`
  - `src/config.js`
  - `src/proxy/forward.js`
  - `backend-demo/server.js`
  - `.env` (added `GATEWAY_SHARED_SECRET`, never logged)
  - `.env.example` (added `GATEWAY_SHARED_SECRET` placeholder)
- **Added/Updated in `tests/`:**
  - `tests/package.json`, `tests/jest.config.js`, `tests/security.spec.js`, `tests/resilience.spec.js`, `tests/benchmark.js`, `tests/REPORT.md`
- **Confirmed Untouched:** `src/threat/rules.js`, `src/dashboard.js`, `tests/*.test.js`, `package.json`, `package-lock.json`, `config/api-keys.json`.

---

## 5. Command to Re-Run All Tests

```bash
npm --prefix tests test && npm --prefix tests run bench
```
