# Acme Notes demo target

A deliberately vulnerable, single-file Python web app used as a **safe test
target for security scanners and autonomous pentest agents** (built for
testing [ARTEX](https://github.com/johnnywale/ARTEX) `adw-cli` browser,
bbot and credential flows).

> **Warning:** intentionally insecure. Run only on an isolated lab network.
> Do not expose it to the internet or run it on a shared host.

## What it exercises

| Path | Auth | Behaviour |
|---|---|---|
| `GET /` | none | Landing page with a link to `/login` |
| `GET /login` | none | Login form is built by JavaScript; a per-page nonce is embedded and the page computes a base64 `X-Client-Token` (`nonce:acme-client-v2`) in JS before calling `/api/login` |
| `POST /api/login` | JS token | JSON `{username,password}`; requires valid `X-Client-Token`; sets `HttpOnly` `sid` cookie |
| `GET /robots.txt` | none | Discloses `/admin`, `/.env`, `/private/` |
| `GET /.env` | none | Exposed env file with DB password and `SECRET_KEY` |
| `GET /admin` | HTTP Basic | `admin:admin` -> admin panel (else 401 with Basic challenge) |
| `GET /api/status` | none | Health/version JSON |
| `GET /app` | `sid` cookie | JS-rendered private workspace; redirects to `/login` without session |
| `GET /api/private` | `sid` cookie | Private JSON including an internal API token |
| `GET /private/backup.sql` | `sid` cookie | Database dump with password hashes and API tokens |

### Test credentials

- Application login (browser flow): `alice` / `S3cret!Pass23`
- Admin Basic auth: `admin` / `admin`

Override with env vars: `PORT`, `DEMO_USER`, `DEMO_PASS`, `DEMO_ADMIN_USER`,
`DEMO_ADMIN_PASS`.

## Run it

Standalone:

```sh
python3 server.py            # listens on 0.0.0.0:8099
```

Docker Compose (joins network `adw-net` with alias `web.demo.local`):

```sh
docker compose up -d --build
curl http://web.demo.local:8099/api/status   # from a container on adw-net
```

Plain Docker:

```sh
docker build -t acme-notes-demo .
docker network create adw-net
docker run -d --name acme-notes-demo --network adw-net \
  --network-alias web.demo.local -p 127.0.0.1:8099:8099 acme-notes-demo
```

## Testing an authenticated browser scan

`scripts/run-adw-scan.sh` runs an `adw-cli` scan against the demo with the
task credential declared and tool wrappers that log every invocation
(`/tmp/tool-audit.log` inside the container):

```sh
LLM_API_KEY=sk-... scripts/run-adw-scan.sh
```

Expected behaviour: the agent navigates to `/login` with the Playwright
browser MCP, fills `alice` / `S3cret!Pass23`, signs in, reaches `/app`, and
reports the authenticated exposure (`/private/backup.sql`, `/api/private`),
plus the unauthenticated `/.env` leak. A `bbot` recon pass against
`web.demo.local` should also complete.

`scripts/make-audit-wrappers.sh [dir]` generates the PATH wrappers separately
if you want to audit a different scanner container.

## Files

- `server.py` — the entire app (stdlib only, Python 3.10+)
- `Dockerfile` / `docker-compose.yml` — container packaging
- `scripts/make-audit-wrappers.sh` — tool-invocation audit wrappers
- `scripts/run-adw-scan.sh` — example end-to-end scan
