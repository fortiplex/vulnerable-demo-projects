# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Repository purpose

This is a collection of demo applications used for security scanner testing, demos, and education. Most have **intentionally vulnerable** code; one (`realistic-juice-shop/`) is a working app whose dependency manifest is the demo target rather than its source. Each subdirectory is an independent project with its own stack, setup, and (where present) deeper docs. **Never deploy any of these to a public or production environment.**

When asked to "fix" code in the vulnerable demos, first confirm intent — some bugs are deliberate teaching artifacts that the project's value depends on. Prefer adding new vulnerable patterns or hardening separate copies over silently patching existing demos.

## Subprojects

| Path | Stack | What it demonstrates | Deeper docs |
|---|---|---|---|
| `agent-test-project/` | FastAPI + MySQL, JWT auth | "Fruit Juice" CRUD API (OWASP Juice Shop riff) — public read, JWT-protected admin | `agent-test-project/CLAUDE.md` |
| `patient-care-app/` | FastAPI + SQLite, Fernet PHI encryption, RBAC | EMR app with audit logging, role-based access (admin/provider/nurse), encrypted PHI | `patient-care-app/CLAUDE.md` |
| `php-auth-bypass/` | PHP 7.4 + Apache (Docker) | Auth bypass via PHP type juggling (`==` vs `===`) on a JSON login endpoint | `php-auth-bypass/README.md` |
| `realistic-juice-shop/` | Vue 3 + Hono + Prisma 7 (Node 20+) | Working juice shop. Every direct dep pinned to a version published within 14 days — target for supply-chain scanners that flag "very recently published" deps. See its `recent-deps-report.md`. | `realistic-juice-shop/CLAUDE.md` |
| `bola-example/` | FastAPI + SQLAlchemy + SQLite, JWT auth | Calendly-for-Teams scheduling backend; vuln branches each introduce one SAST-evading BOLA pattern | `bola-example/CLAUDE.md` |

The two FastAPI projects look superficially similar but are unrelated — they have separate `backend/`, `requirements.txt`, `.env.example`, and `app/` trees. Don't share code or assume conventions cross over.

## Working in a subproject

Always `cd` into the subproject directory before running setup, server, or DB commands — module imports (`app.main:app`), env files, and Docker compose files are all relative to that root.

- `agent-test-project/backend/`: `docker-compose up` for MySQL, then `uvicorn app.main:app --reload` (see its CLAUDE.md for env setup, password hash generation, JWT secret).
- `patient-care-app/backend/`: `python seed_data.py` to create the SQLite DB and demo users, then `uvicorn app.main:app --reload`. SQLite file `patient_care.db` is gitignored.
- `php-auth-bypass/`: `docker-compose up` from the project root, then visit `http://localhost:8080`.
- `realistic-juice-shop/`: requires Node 20+ (`nvm install 22`). Run `npm install`, `npm run db:migrate`, `npm run db:seed`, `npm run dev` in `backend/`, then `npm install`, `npm run dev` in `frontend/`.
- `bola-example/backend/`: `python seed_data.py` to create the SQLite DB and demo users, then `uvicorn app.main:app --reload`. SQLite file `bola.db` is gitignored. Five `bola/*` branches each introduce one BOLA vulnerability — see `bola-example/README.md` for the index.

There are no automated tests in any subproject; verification is manual via Swagger UI (`/docs`, `/redoc`) for the FastAPI apps, `curl` for the PHP demo, and a manual smoke flow for the Vue app.

## Cross-project notes

- No top-level build, lint, or test tooling — each project stands alone.
- Per-project `CLAUDE.md` files are authoritative for code conventions inside that project. Defer to them rather than generalizing patterns across projects.
