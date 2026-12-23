# API Shield – Security Test Suite (T1–T25)

> Single-command run from the **repo root**.

## Prerequisites

| Service | How to start |
|---------|-------------|
| Memurai (Redis) | Should already be running as a Windows service on `127.0.0.1:6379` |
| Gateway | Not required – the suite starts its own in-process instances |
| Backend | Not required – the suite starts its own in-process instances |
| Live gateway on :3000 | Required **only for T25** (dashboard without login) |

> T20 (direct backend bypass) requires the **live backend on :4000** to have been started with `GATEWAY_SHARED_SECRET` set. If neither condition is met the test is automatically **SKIPPED** with a clear note.

## Run

```powershell
# From the repo root
npm --prefix tests test -- --testPathPattern=security/suite
```

Or run only the security suite with its own jest config:

```powershell
Set-Location D:\Adventure_Technologies\API_CHEILD\tests
node --env-file-if-exists=../.env ./node_modules/jest/bin/jest.js --config security/jest.config.js --runInBand security/suite.spec.js
```

## What is tested

| ID  | Area | Description |
|-----|------|-------------|
| T01 | Auth | Valid API key → 2xx |
| T02 | Auth | Invalid API key → 401 |
| T03 | Auth | Expired API key → 401 |
| T04 | Auth | Inactive (revoked) API key → 401/403 |
| T05 | Auth | Valid JWT → 2xx |
| T06 | Auth | Invalid JWT → 401 |
| T07 | Auth | Tampered JWT / alg:none → 401 |
| T08 | Auth | JWT without admin scope cannot reach admin API → 403 |
| T09 | Auth | No authentication at all → 401 |
| T10 | Threat | SQLi in query / body / header → 403, logged |
| T11 | Threat | XSS in query / body → 403, logged |
| T12 | Threat | Malformed JSON body → 400, no stack trace |
| T13 | Threat | Oversized body (10 MB) → 413, no crash |
| T14 | Rate | Exceed rate limit → 429 + Retry-After |
| T15 | Rate | Brute-force: 5 bad auth attempts → IP flagged/throttled |
| T16 | Rate | Rate counters isolated per IP |
| T17 | Rate | Fake X-Forwarded-For with trustProxy=false → real IP counted |
| T18 | Rate | Rate counter resets after window expires |
| T19 | Resil | Redis down → fail-open (requests served, no crash) |
| T20 | Resil | Direct backend bypass blocked (403) or SKIPPED |
| T21 | Resil | 1000 parallel requests → success rate + p95 latency |
| T22 | Resil | Audit logs redact API keys / JWTs / passwords |
| T23 | Resil | PostgreSQL down → no crash, graceful degraded mode |
| T24 | Dash | Dashboard auth: valid creds → 200; invalid → 403 |
| T25 | Dash | Dashboard metrics/events unauthenticated → 403 |

## Notes

- The suite uses **in-process gateway + backend** instances on ephemeral ports for most tests (T01–T22, T24). No external services are needed except Memurai.
- T20 and T25 hit the **live** ports (`:3000` / `:4000`). They are SKIPPED automatically when the services are not reachable.
- T19 uses a TCP proxy to simulate Redis going down without touching the real Memurai service.
- Test data (API keys, JWT secrets, passwords) are generated fresh per run via fixtures. No real `.env` values are read or printed.
