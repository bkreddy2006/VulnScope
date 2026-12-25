# VulnScope

**Modular Web Application Vulnerability Assessment Platform**

VulnScope is a locally runnable, full-stack web application vulnerability assessment platform inspired by OWASP ZAP's baseline philosophy. It provides a clean, understandable, modular scanning engine paired with a FastAPI backend, SQLite persistence, ReportLab PDF reporting, and a React + TypeScript SOC dashboard.

> **Responsible Use Notice:** VulnScope is strictly designed for assessing web applications that you own or have explicit written authorization to test. All built-in scanning modules perform passive or safe, non-destructive checks only.

---

## Features

- **User Authentication & Isolation** — Argon2id password hashing, JWT authentication with expiry and logout token revocation, protected endpoints, and strict per-user scan/finding ownership.
- **Target Scope Validation & SSRF Protection** — Accepts only `http://` and `https://` URLs, blocks embedded credentials, cloud metadata endpoints (in *all* modes), unauthorized private/loopback/link-local IPs, DNS rebinding changes, and unsafe redirect hops. Enforces connection timeouts, response-size limits, request pacing, and concurrency limits.
- **Two Explicit Target Modes:**
  - **Public Authorized Mode** — Allows validated public IPs only.
  - **Local Lab Mode** — Requires explicit opt-in (`LOCAL_LAB_MODE_ENABLED=true`) *and* an exact host/IP/CIDR match in `LOCAL_LAB_ALLOWED_HOSTS` (for targets like OWASP Juice Shop).
- **Modular Scanning Engine** — 7 independent Python scanner modules with execution status, timeout protection, cooperative cancellation, error isolation, and normalized evidence-backed findings.
- **Finding Normalization & Secret Redaction** — Deduplicates findings with SHA-256 fingerprints, enforces calibrated severities (`Critical`, `High`, `Medium`, `Low`, `Informational`) and justified CVSS 4.0 scores, and automatically redacts cookies, tokens, and credentials.
- **Real-Time Progress & Cancellation** — FastAPI background scan execution with live progress updates (polling & SSE endpoint `/api/scans/{scan_id}/events`) and cooperative cancellation.
- **Professional PDF Security Reports** — ReportLab PDF generator producing branded reports with executive summary, scope & authorization record, methodology table, severity chart, detailed technical findings, sanitized evidence, remediation guidance, limitations, disclaimer, and page numbers.
- **Modern Dark SOC Dashboard** — 9 responsive pages built with React, TypeScript, Vite, Tailwind CSS, Recharts, and Lucide React. All statistics are pulled live from SQLite.

---

## System Architecture

```text
React Frontend (TypeScript + Vite + Tailwind + Recharts)
        │
        │ REST API / SSE (JWT Auth)
        ▼
FastAPI Backend (Authentication, Authorization, Pagination)
        │
        ▼
Scan Management Service (Concurrency Limits, Cancellation, Audit Log)
        │
        ▼
Target Scope Validator & SafeHTTPClient (SSRF / DNS Rebinding / Redirect Guards)
        │
        ▼
Modular Scanning Engine
   ├── Module A: HTTP Security Headers
   ├── Module B: TLS/SSL Certificate & Protocol Analysis
   ├── Module C: Cookie Security Analysis (Values Redacted)
   ├── Module D: CORS Configuration Analysis
   ├── Module E: Safe HTTP Method Analysis
   ├── Module F: Information Disclosure & Bounded Exposure Probes
   └── Module G: OWASP ZAP Baseline Integration (Optional, Passive Only)
        │
        ▼
Finding Normalization & Deduplication Engine
        │
        ├──► SQLite Database (SQLAlchemy ORM)
        └──► ReportLab PDF Report Engine (./reports/)
```

---

## Technology Stack

- **Backend:** Python 3.12+, FastAPI, SQLAlchemy 2, SQLite (WAL + FK enforcement), Pydantic v2, HTTPX, BeautifulSoup4, Python `ssl`, Cryptography, ReportLab, Argon2-cffi, PyJWT, Pytest
- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS, Recharts, Lucide React, React Router, Axios
- **Security Tooling:** Optional OWASP ZAP Baseline (`zap-baseline.py` passive scan only)
- **Deployment:** Docker, Docker Compose, Nginx

No paid APIs, external AI APIs, or GPU hardware are required.

---

## Quick Start (Docker Compose)

```bash
# 1. Clone the repository
git clone https://github.com/bkreddy2006/VulnScope.git
cd VulnScope

# 2. Create environment file and set a strong JWT secret
cp .env.example .env
# Generate a secret: openssl rand -hex 32

# 3. Start VulnScope (Frontend on :5173, Backend API on :8000)
docker compose up --build
```

Open the dashboard at **http://localhost:5173** and interactive API docs at **http://localhost:8000/docs**.

### Optional: Start Local Lab Target (OWASP Juice Shop)

```bash
docker compose --profile lab up --build
```

In the VulnScope UI, select **New Scan**, choose **Local Lab Mode**, enter `http://juice-shop:3000` (from Docker) or `http://localhost:3000` (from host), confirm authorization, and launch the scan.

---

## Local Development Setup (Without Docker)

### Backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

export DATABASE_URL="sqlite:///../data/vulnscope.db"
export REPORTS_DIR="../reports"
export LOCAL_LAB_MODE_ENABLED=true
export LOCAL_LAB_ALLOWED_HOSTS="localhost,127.0.0.1"

uvicorn app.main:app --reload --port 8000
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Vite dev server runs on **http://localhost:5173** and automatically proxies `/api/*` requests to `http://localhost:8000`.

---

## Technical Operation of Each Scanner Module

| Module | File | What It Checks | Safety Guarantees |
| --- | --- | --- | --- |
| **A. HTTP Security Headers** | `http_checks.py` | Evaluates CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy for missing, weak, or invalid values. | Purely passive inspection of response headers. Calibrated severities (missing headers are not blindly rated High). |
| **B. TLS/SSL Analysis** | `tls_checks.py` | Uses strict verified handshakes (`CERT_REQUIRED` + hostname check) to inspect expiry, self-signed state, issuer, SAN hostname match, key length, signature hash, negotiated protocol, and legacy TLS 1.0/1.1 acceptance. | Always attempts strict verification first. Secondary diagnostic handshake never transmits HTTP data or credentials. |
| **C. Cookie Security** | `cookie_checks.py` | Inspects `Set-Cookie` headers for missing `HttpOnly`, missing `Secure` over HTTPS, missing/weak `SameSite`, and excessive lifetime on session cookies. | **Never stores actual cookie values.** Only attribute flags and cookie name are recorded. |
| **D. CORS Analysis** | `cors_checks.py` | Issues controlled GET probes with synthetic `Origin` headers (`https://audit-origin.invalid`, `null`) to check wildcard `*`, origin reflection, credential pairing, and `Vary: Origin`. | Non-destructive probes only. Accurately classifies wildcard `*` without credentials as Informational. |
| **E. HTTP Methods** | `method_checks.py` | Enumerates advertised methods via `OPTIONS` (`Allow` / `Access-Control-Allow-Methods`) and runs a harmless credential-free `TRACE` reflection check. | Never sends destructive `POST`, `PUT`, `PATCH`, or `DELETE` requests. |
| **F. Information Disclosure** | `exposure_checks.py` | Checks `Server`, `X-Powered-By`, `X-AspNet-Version`, generator meta tags, directory listings, and 5 curated safe probes (`robots.txt`, `.well-known/security.txt`, `.git/HEAD`, `.env`, `server-status`). | Response reads capped at 2 KiB solely for signature matching. Never downloads or stores sensitive file contents. |
| **G. OWASP ZAP Baseline** | `zap_integration.py` | Optionally runs `zap-baseline.py` (passive scan only) via Docker or local binary and parses JSON alerts into normalized VulnScope findings. | Never falls back to active scanning. Reports clear `unavailable` / `skipped` status when ZAP is absent. |

---

## Optional OWASP ZAP Baseline Setup

```bash
docker pull ghcr.io/zaproxy/zaproxy:stable
```

Then set in `.env`:

```env
ZAP_ENABLED=true
ZAP_RUNNER=docker
ZAP_DOCKER_IMAGE=ghcr.io/zaproxy/zaproxy:stable
```

Note: When running the backend inside Docker Compose, Docker-based ZAP invocation requires access to the host Docker daemon or running the backend locally (`ZAP_RUNNER=local` or `docker` CLI on host). The Settings page always reports live availability accurately.

---

## REST API Overview

| Method | Endpoint | Description |
| --- | --- | --- |
| `POST` | `/api/auth/register` | Register a new user account (Argon2id) |
| `POST` | `/api/auth/login` | Authenticate and obtain JWT |
| `POST` | `/api/auth/logout` | Revoke current JWT token |
| `GET` | `/api/auth/me` | Current user profile |
| `PATCH` | `/api/auth/preferences` | Update default scan mode |
| `POST` | `/api/scans` | Validate scope & authorization, queue async scan |
| `GET` | `/api/scans` | List scans (search, status filter, sort, pagination) |
| `GET` | `/api/scans/{scan_id}` | Get scan status, module results, and progress |
| `POST` | `/api/scans/{scan_id}/cancel` | Cancel a queued or running scan |
| `GET` | `/api/scans/{scan_id}/events` | SSE live progress stream |
| `GET` | `/api/findings` | List findings (severity/category filter, search, sort) |
| `GET` | `/api/findings/{finding_id}` | Detailed finding view |
| `GET` | `/api/scans/{scan_id}/findings` | Findings scoped to a single scan |
| `GET` | `/api/dashboard/stats` | Real DB-backed KPI counts & chart series |
| `GET` | `/api/dashboard/recent-scans` | Most recent 8 scans |
| `GET` | `/api/dashboard/system-status` | Lab mode & ZAP availability status |
| `GET` | `/api/reports/{scan_id}/pdf` | Generate and download ReportLab PDF report |
| `GET` | `/api/health` | Service liveness check |

---

## Running Tests

### Unit & Integration Tests (Mocked HTTP — No Public Internet Required)

```bash
cd backend
source .venv/bin/activate
pytest -v
```

### OWASP Juice Shop Local Lab Integration Test

```bash
docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop:latest
cd backend
source .venv/bin/activate
JUICE_SHOP_URL=http://127.0.0.1:3000 pytest app/tests/test_juice_shop_integration.py -v
```

---

## Screenshots

### Sign In
![VulnScope Sign In](docs/screenshots/login.png)

> Run `docker compose --profile lab up --build` locally and open `http://localhost:5173` to capture your own Dashboard, Active Scan, and Finding Details screenshots under `docs/screenshots/`.

### Accessing Reports From Docker

Generated PDFs are stored inside the persistent named volume `vulnscope_reports` (avoiding host bind-mount permission issues for the non-root backend user). Download them directly from the UI/API, or copy them to your host:

```bash
docker compose cp backend:/app/reports ./reports
```

---

## Security Precautions

- Never expose VulnScope directly to the public internet without TLS termination, a persistent strong `JWT_SECRET_KEY`, and production reverse proxy hardening.
- Only enable `LOCAL_LAB_MODE_ENABLED=true` on isolated developer/lab machines.
- Never commit `.env`, `data/*.db`, or `reports/*.pdf`.

## Known Limitations

- In-memory JWT logout revocation list and `asyncio` background task runner are designed for single-worker local deployments. Multi-worker production deployments should back both with Redis/Celery.
- No active exploitation modules (SQLi, XSS fuzzing, authenticated business logic) are included in Version 1 by design.
- PDF charts use a lightweight ReportLab horizontal bar chart for portability without headless browser dependencies.

## Future Improvements

- Celery + Redis distributed scan queue and persistent token revocation store.
- Controlled, opt-in local-lab active checks (e.g., harmless canary XSS validation).
- JavaScript endpoint discovery & authenticated session assessment workflows.
- Scheduled recurring assessments and email/webhook alerting.
- Export formats in addition to PDF (JSON, SARIF, CSV).
