# FinPulse lab (`lab/`)

Deliberately vulnerable multi-tenant SaaS (Org Alpha SRL / Org Beta SA). Contract: see the course `LAB_SPEC.md` (routes, payloads, error texts).

| Command | Effect |
|---|---|
| `npm ci && npm start` | vulnerable mode on :3000 |
| `npm run start:secure` | secure mode on :3001 (`--mode secure --port 3001`) |
| `FINPULSE_MODE=secure PORT=3001 npm start` | same via environment |
| `HOST` env / `--host` | bind address, default **`127.0.0.1`** (loopback only). The Docker image sets `HOST=0.0.0.0` *inside* the container; `docker-compose.yml` publishes the ports on `127.0.0.1` only. Never expose the vulnerable mode on a network interface. |
| `npm run reset` | `POST /__lab/reset` to the running lab |
| `npm run selfcheck` | asserts that no module uses `child_process` |
| `npm run test:unit` | unit tests (simulated shell, sanitiser, query matcher, SSRF resolver) |
| `npm run audit:vuln` / `npm run audit:secure` | npm audit of the vulnerable / secure dependency profile |

Source map: `src/config.js` (mode), `src/app.js` (headers, CORS, TRACE, logging, error handler), `src/auth.js` (JWT), `src/routes/ops.js` (S2 + `/__lab/*`), `src/routes/auth.js` (S3), `src/routes/reports.js` (S4/S6 comments), `src/routes/api.js` (S4/S5/S6), `src/routes/s7.js` (S7), `src/routes/pages.js` (web UI), `src/csrf.js` (anti-CSRF double-submit token for every form + cookie-authenticated `/api/v1` calls, secure mode – lab v4), `src/shell.js` (simulated shell), `src/ssrf.js` (fake network), `src/sanitize.js`, `src/minimongo.js`, `src/db.js` (sql.js).

Safety by design: no `child_process`; file writes only under `lab/data/` (uploads) and `lab/logs/`; SSRF requests never leave the process except loopback calls to the lab itself; `/__lab/reset|mailbox|logs` answer only to localhost (Docker sets `FINPULSE_ALLOW_REMOTE_LAB=1` because the host reaches the container through the Docker bridge).
