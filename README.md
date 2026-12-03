# FlagGuard — Feature Flag & Rollout Management System

[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![SQLAlchemy 2.0](https://img.shields.io/badge/ORM-SQLAlchemy%202.0-D71F00.svg?logo=sqlalchemy&logoColor=white)](https://www.sqlalchemy.org/)
[![PostgreSQL](https://img.shields.io/badge/Database-PostgreSQL%20%2F%20Neon-336791.svg?logo=postgresql&logoColor=white)](https://neon.tech)
[![Vercel](https://img.shields.io/badge/Deployment-Vercel%20Serverless-000000.svg?logo=vercel&logoColor=white)](https://vercel.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> A production-grade, lightweight Feature Flag & Rollout Management SaaS with an **Automated Circuit Breaker Kill-Switch**, **Deterministic SHA-256 Hash Rollouts**, **Scheduled Time-Window Activations**, and **Real-Time Synchronized Governance**. Built as an agile alternative to heavyweight enterprise solutions like LaunchDarkly.

---

## 🚀 Live Demo & Seeded Credentials

| Platform | URL |
|---|---|
| **Live Web App** | `[https://flagguard-feature-flag-system.vercel.app]` *(e.g. `https://flagguard.vercel.app`)* |
| **API Interactive Docs** | `[YOUR_VERCEL_URL]/docs` |
| **API Health Status** | `[YOUR_VERCEL_URL]/api/health` |

### Pre-Seeded Demo Accounts
Both roles are pre-seeded in the database for instant testing:

| Role | Email | Password | Access Scope |
|---|---|---|---|
| **Platform Administrator** | `admin@flagguard.io` | `Admin@123` | Full Governance Console (`/admin.html`), User & Role Management, Global Metrics, Kill-Switch Incidents |
| **Lead Developer** | `dev1@test.com` | `Test@123` | Developer Workspace (`/dashboard.html`), Project Creation, Flag Toggles, Rollout Sliders, Live Evaluation Simulator |

---

## 💡 Problem Statement & Architectural Solution

Modern engineering teams need to decouple feature releases from code deployments. However, enterprise tools like LaunchDarkly and Split are often too bloated and expensive, while basic environment variables require full redeployments and offer no runtime safety guards.

**FlagGuard solves this with five core architectural capabilities:**

1. **Deterministic Stateless Percentage Bucketing**:
   - Evaluates rollout percentages without storing user state or incurring database round-trips for bucketing.
   - Computes `SHA256(project_id : flag_key : user_id) % 100`.
   - Guarantees that a user consistently stays in their assigned bucket across cold starts, serverless invocations, and multiple client SDK calls.

2. **Automated Circuit Breaker Kill-Switch**:
   - SDK clients report runtime exceptions via `POST /api/v1/report-error`.
   - The engine computes error spikes across a rolling 60-second window using composite PostgreSQL index scans (`idx_flag_errors_flag_created`).
   - If error count crosses the configured threshold, the circuit breaker **instantly trips**, disabling the flag globally and recording an `AUTO_KILL_TRIGGERED` audit event.
   - Re-enabling the flag requires developer acknowledgment via 1-click recovery.

3. **Time-Window Rollouts & Scheduled Expiry**:
   - Supports UTC-aware activation start and end windows.
   - Automatically remains disabled before `start_time` and auto-expires after `end_time` without cron jobs or background workers.

4. **Real-Time Cross-Panel Synchronization & RBAC**:
   - Enforces PostgreSQL verification on every authenticated call (detecting suspension or role promotion/demotion immediately).
   - Injects `Cache-Control: no-store, no-cache, must-revalidate` on all `/api/*` routes.
   - Frontend SPAs use lightweight 8-second polling + focus/visibility triggers guarded by interaction checks (`isUserInteracting()`) to seamlessly sync without flashing spinners or interrupting open modals.

5. **Serverless-Optimized Database Pooling & SDK Rate Limiting**:
   - Automatically switches to SQLAlchemy `NullPool` with `pool_pre_ping=True` when running in Vercel Serverless (`VERCEL=1`), preventing Neon/Supabase connection exhaustion on cold starts.
   - Sliding-window in-memory rate limiter protects public SDK endpoints at 120 requests / 60 seconds per API key, returning standard `X-RateLimit-*` and `429 Retry-After` headers.

---

## 🛠️ Complete Tech Stack

- **Backend**: Python 3.10+, FastAPI, SQLAlchemy 2.0, PostgreSQL (`psycopg2-binary` & `psycopg`), JWT (`python-jose`, `passlib[bcrypt]`).
- **Frontend**: Pure HTML5, Modern CSS3 (Linear/Vercel slate theme, CSS custom properties, responsive), Vanilla JavaScript (Fetch API, zero frameworks or CDN bloat).
- **Database**: PostgreSQL (Neon Serverless with connection pooling), compatible with SQLite for zero-config local testing.
- **Deployment**: Dual-target support for **Localhost (`uvicorn`)** and **Vercel Serverless (`vercel.json`)**.

---

## 📁 Repository Structure

```text
FlagGuard/
├── app/
│   ├── database.py              # SQLAlchemy 2.0 engine, NullPool for Vercel, Neon URI normalization
│   ├── models.py                # Database models (User, Project, FeatureFlag, FlagError, AuditLog)
│   ├── auth.py                  # Bcrypt hashing, JWT tokens, require_admin, get_current_user
│   ├── main.py                  # FastAPI entrypoint, lifespan seeding, /api/health, static routes
│   ├── routes/
│   │   ├── auth_routes.py       # POST /api/auth/register, /login, GET /me
│   │   ├── admin_routes.py      # /api/admin/* (stats, users, role update, status, projects, audit, incidents)
│   │   ├── dev_routes.py        # /api/dev/* (projects, rotate-key, flags, audit-logs)
│   │   └── public_routes.py     # /api/v1/* (Public SDK: evaluate, flags/{key}, report-error kill-switch)
│   └── utils/
│       ├── audit.py             # Structured audit logger
│       └── rate_limiter.py      # Thread-safe sliding-window SDK rate limiter (120 req / 60s)
├── static/
│   ├── css/
│   │   └── style.css            # Dark slate SaaS design system (Linear / Vercel style)
│   ├── js/
│   │   ├── auth.js              # Auth state, last-login-email helper, toasts, role routing
│   │   ├── admin.js             # Administrator Console SPA with live sync & human-readable audit
│   │   └── dashboard.js         # Developer Dashboard with Live Evaluation & Kill-Switch Simulator
│   ├── index.html               # Authentication portal (Sign In / Register)
│   ├── admin.html               # Platform Governance & Role Management Console
│   └── dashboard.html           # Developer Workspace with Live Simulator
├── scripts/
│   └── reset_demo_db.py         # Standalone PostgreSQL demo reset & seed utility
├── requirements.txt             # Pinned production dependencies
├── vercel.json                  # Vercel Serverless & static routing specification
├── .env.example                 # Sanitized environment template
├── schema.sql                   # Raw PostgreSQL DDL with composite indexes
└── test_*.py                    # Automated test suites (isolated against SQLite)
```

---

## ⚡ Local Setup & Development

### 1. Clone & Install Dependencies

```bash
git clone https://github.com/your-username/flagguard.git
cd flagguard

# Create and activate virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Configure Environment Variables

```bash
cp .env.example .env
```

Edit `.env`:
```ini
# For zero-config local testing with SQLite:
DATABASE_URL=sqlite:///./flagguard.db

# Or for Neon / Supabase cloud PostgreSQL:
# DATABASE_URL=postgresql://user:password@ep-your-neon-host.neon.tech/neondb?sslmode=require

SECRET_KEY=your-secure-random-secret-key-min-32-chars
ADMIN_EMAIL=admin@flagguard.io
ADMIN_PASSWORD=Admin@123
```

### 3. Start Development Server

```bash
uvicorn app.main:app --reload --port 8000
```

Open [http://localhost:8000](http://localhost:8000) in your browser:
- **Sign In**: `admin@flagguard.io` / `Admin@123` or `dev1@test.com` / `Test@123`
- **Interactive OpenAPI Docs**: [http://localhost:8000/docs](http://localhost:8000/docs)
- **Health Check**: [http://localhost:8000/api/health](http://localhost:8000/api/health)

---

## ☁️ Deploying to Vercel Serverless

1. **Push your code to GitHub**:
   ```bash
   git init
   git add .
   git commit -m "Initial commit of FlagGuard"
   git branch -M main
   git remote add origin https://github.com/your-username/flagguard.git
   git push -u origin main
   ```
   *(Your `.gitignore` automatically protects `.env`, preventing credentials from leaking).*

2. **Deploy on Vercel**:
   - Go to [vercel.com](https://vercel.com) &rarr; **Add New Project** &rarr; Select your GitHub repository.
   - In **Environment Variables**, add:
     - `DATABASE_URL`: Your Neon PostgreSQL connection string (with `?sslmode=require`).
     - `SECRET_KEY`: A cryptographically secure random string.
     - `ADMIN_EMAIL`: `admin@flagguard.io`
     - `ADMIN_PASSWORD`: `Admin@123`
   - Click **Deploy**. Vercel will build the Python serverless function and static assets as defined in `vercel.json`.

---

## 🔑 Complete API Reference

### 1. System & Health
| Method | Endpoint | Description | Auth |
|---|---|---|---|
| `GET` | `/api/health` | Executes `SELECT 1` against PostgreSQL | Public |

### 2. Authentication (`/api/auth/*`)
| Method | Endpoint | Description | Auth |
|---|---|---|---|
| `POST` | `/api/auth/register` | Register new developer account | Public |
| `POST` | `/api/auth/login` | Authenticate and obtain JWT bearer token | Public |
| `GET` | `/api/auth/me` | Fetch latest authenticated profile from database | Bearer Token |

### 3. Admin Panel & Role Management (`/api/admin/*`)
*Protected by `require_admin` dependency.*

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/admin/stats` | Aggregated platform KPIs (users, projects, flags, incidents) |
| `GET` | `/api/admin/users` | List users with role, project count, flag count, and status |
| `PATCH` | `/api/admin/users/{id}/role` | Promote to Admin or Revoke Admin (with last-admin protection) |
| `PATCH` | `/api/admin/users/{id}/status` | Suspend or reactivate developer account |
| `GET` | `/api/admin/projects` | List all platform projects with masked API keys |
| `GET` | `/api/admin/audit-logs` | Filterable, paginated global compliance audit trail |
| `GET` | `/api/admin/incidents` | Live list of feature flags auto-killed by the circuit breaker |

### 4. Developer Workspace (`/api/dev/*`)
*Protected by `get_current_user` dependency (strictly scoped to user ID).*

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/dev/projects` | List projects owned by the developer with flag counts |
| `POST` | `/api/dev/projects` | Create project & generate secure `fg_live_` / `fg_dev_` API key |
| `POST` | `/api/dev/projects/{id}/rotate-key` | Cryptographically rotate project API key |
| `DELETE` | `/api/dev/projects/{id}` | Delete project & cascade flags and error logs |
| `GET` | `/api/dev/projects/{id}/flags` | List flags for project with 60-second rolling error counts |
| `POST` | `/api/dev/projects/{id}/flags` | Create feature flag (rollout %, time window, kill threshold) |
| `PATCH` | `/api/dev/flags/{id}` | Update rollout %, toggle on/off, or recover auto-killed flag |
| `DELETE` | `/api/dev/flags/{id}` | Delete feature flag |
| `GET` | `/api/dev/audit-logs` | Latest developer audit activity feed |

### 5. Client SDK & Kill-Switch (`/api/v1/*`)
*Authenticated via `X-API-Key` header. Protected by sliding-window rate limiting (120 req / 60s).*

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/v1/evaluate?flag={key}&user_id={uid}` | Evaluates flag with deterministic SHA-256 bucketing |
| `GET` | `/api/v1/flags/{flag_key}?user_id={uid}` | RESTful evaluation endpoint for client libraries |
| `POST` | `/api/v1/report-error` | Reports runtime error and trips circuit breaker if threshold exceeded |

---

## 🧪 Automated Test Verification

All automated tests use dedicated, isolated SQLite databases to avoid polluting cloud production data:

```bash
# Verify Auth & Static File Serving
python test_phase1.py

# Verify Admin Governance & Aggregations
python test_phase2.py

# Verify Developer Management & Kill-Switch Circuit Breaker
python test_phase3.py

# Verify Role Management (Promote / Revoke Admin & Self-Demotion Guards)
python test_role_management.py

# Verify Health Check & SDK Rate Limiter (120 req / 60s)
python test_rate_limiter_and_health.py

# Verify Credential Purge & Frontend Auth Security
python test_last_login_email.py
```

---

## 📄 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
