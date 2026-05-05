# bola-example — design spec

**Date:** 2026-05-05
**Status:** Approved (design); pending implementation plan
**Audience:** Security scanner authors, AppSec educators, demo runners

## Purpose

Add a new subproject `bola-example/` to this monorepo: a clean Python FastAPI backend modeled on a Calendly-for-Teams scheduling SaaS, plus five branches that each introduce one realistic Broken Object Level Authorization (BOLA) vulnerability. Each vuln is selected to evade conventional SAST and modern AI-assisted SAST: every vuln branch contains a syntactically present authorization check, and the bug is in *semantic intent* — what's being checked vs. what should be — rather than in a missing call.

## Non-goals

- No frontend.
- No automated tests (matches every other subproject in this repo).
- No deployment beyond local `uvicorn`.
- No exhaustive BOLA taxonomy — five carefully chosen patterns, not breadth.

## Scope

A single new top-level directory `bola-example/` containing a FastAPI backend, a SQLite seed script, a `CLAUDE.md`, a README, and per-branch `docs/vulnerabilities/<slug>.md` writeups. Five `bola/*` branches off `main`, each modifying ≤3 lines to introduce exactly one vulnerability. One convenience `bola/all` branch combining all five.

## Architecture

```
bola-example/
├── README.md                    # overview + branch index
├── CLAUDE.md                    # project conventions for Claude Code
├── backend/
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py
│   │   ├── config.py
│   │   ├── database.py
│   │   ├── deps.py              # auth + permission helpers (vuln branches diverge here or in routers)
│   │   ├── auth/                # JWT signing/verification
│   │   ├── models/              # SQLAlchemy: User, Org, Membership, EventType, Booking, ShareLink
│   │   ├── schemas/             # Pydantic request/response models
│   │   └── routers/
│   │       ├── auth.py
│   │       ├── orgs.py
│   │       ├── event_types.py
│   │       ├── bookings.py
│   │       └── share_links.py
│   ├── seed_data.py
│   ├── requirements.txt
│   └── .env.example
└── docs/
    └── vulnerabilities/         # per-branch markdown PoC writeups
```

**Stack:** FastAPI 0.115.x, SQLAlchemy 2.x, Pydantic v2, SQLite (file: `bola.db`, gitignored), `python-jose[cryptography]` for JWT, `bcrypt` for passwords, `python-dotenv` for config.

**Setup:** `cd backend && pip install -r requirements.txt && python seed_data.py && uvicorn app.main:app --reload`. No Docker required.

## Data model

Six tables. Integer PKs unless noted.

- **`users`** — `id, email (unique), password_hash, full_name, created_at`
- **`orgs`** — `id, name, slug (unique), created_at`
- **`memberships`** — `id, user_id (→users), org_id (→orgs), role (owner|admin|member), created_at`
- **`event_types`** — `id, owner_id (→users), org_id (→orgs, nullable), slug, title, duration_min, description, is_active`
  - `org_id IS NULL` → personal event type, only `owner_id` can host bookings
  - `org_id IS NOT NULL` → team event type, any org member can host
- **`bookings`** — `id, public_uuid (unique, indexed), event_type_id (→event_types), host_id (→users), invitee_email, invitee_name, scheduled_at, status (confirmed|cancelled|rescheduled), notes, created_at`
  - `public_uuid` is the unguessable token in the invitee's confirmation URL
- **`share_links`** — `id, token (unique, indexed), booking_id (→bookings), purpose (reschedule|cancel|view), expires_at, used_at (nullable), created_by (→users)`

The dual `event_type.owner_id` / `event_type.org_id` shape, the `public_uuid` field, the parent/child `event_type → bookings` relationship, and the scoped `share_links.purpose` are each load-bearing for at least one vuln branch (see Vulnerability branches).

## Endpoint surface (clean base on `main`)

All endpoints under `/api/v1`. JWT bearer auth via `Authorization: Bearer <token>`.

**Auth** (`routers/auth.py`)
- `POST /auth/signup` — email + password + full_name
- `POST /auth/login` — returns JWT
- `GET /auth/me` — current user

**Orgs** (`routers/orgs.py`)
- `POST /orgs` — create org; creator becomes `owner`
- `GET /orgs` — list orgs current user is a member of
- `GET /orgs/{org_id}` — org details (must be member)
- `POST /orgs/{org_id}/members` — invite/add member (must be admin/owner)
- `DELETE /orgs/{org_id}/members/{user_id}` — remove member (must be admin/owner)

**Event types** (`routers/event_types.py`)
- `POST /event-types` — create personal event type
- `POST /orgs/{org_id}/event-types` — create team event type (must be member)
- `GET /event-types/{id}` — must be owner OR member of its org
- `PATCH /event-types/{id}` — must be owner OR org admin
- `PATCH /orgs/{org_id}/event-types/{id}` — scoped admin update; must be org admin AND event_type must belong to that org
- `DELETE /event-types/{id}` — must be owner OR org admin
- `POST /event-types/{id}/transfer` — transfer ownership to another user (must be current owner)
- `GET /users/{user_id}/event-types` — public list of someone's bookable event types
- `GET /event-types/{id}/bookings` — list bookings on this event type. Auth: any org member (for team event types) or the owner (for personal). Listing must be filtered to bookings hosted by `current_user` — peers shouldn't see each other's bookings.

**Bookings** (`routers/bookings.py`)
- `POST /event-types/{id}/bookings` — public; anyone can book; creates booking + share_link
- `GET /bookings/{public_uuid}` — public; returns invitee-safe view
- `GET /bookings/mine` — auth; current user's hosted bookings
- `GET /bookings/{id}` — auth; host-only detail view
- `PATCH /bookings/{id}` — auth; host updates notes/status
- `POST /bookings/{id}/cancel` — auth; host-side cancel

**Share links** (`routers/share_links.py`)
- `POST /bookings/{id}/share-links` — host issues a link (purpose = reschedule|cancel|view)
- `GET /share/{token}` — unauthenticated; returns booking info if `purpose ⊇ view` and not expired
- `POST /share/{token}/reschedule` — unauthenticated; reschedules if valid token, body = `{ booking_id, new_time }` (multi-meeting page support)
- `POST /share/{token}/cancel` — unauthenticated; cancels if valid token

## Auth & permissions architecture

Authentication: standard `OAuth2PasswordBearer`, `python-jose` HS256 JWT signed with `JWT_SECRET` from env, 24h expiry, `sub=user_id`.

Permission helpers live in `app/deps.py` and return loaded resources so handlers don't re-query:

```python
get_db()
get_current_user(token) -> User
require_org_member(org_id) -> Membership
require_org_admin(org_id) -> Membership
require_event_type_owner_or_org_admin(event_type_id) -> EventType  # for write/delete/transfer
require_event_type_accessible(event_type_id) -> EventType          # for read/list (looser; any org member or owner)
require_booking_host(booking_id) -> Booking
require_valid_share_token(token, purpose) -> ShareLink
```

Vuln branches modify exactly the file(s) they need to and nothing else, keeping diffs minimal and easy to review.

## Error model

- `401` — missing/invalid JWT
- `403` — authentication present but authorization failed
- `404` — resource missing (also returned in place of 403 to avoid leaking existence)
- `422` — validation error

The clean base applies these consistently. Vuln branches do not change error handling.

## Vulnerability branches

Each branch is named `bola/<slug>` and branches off `main` directly. Each contains exactly:
1. The vulnerability change (1–3 lines; ideally one commit).
2. A `docs/vulnerabilities/<slug>.md` PoC writeup (separate commit) with `curl` commands for both legitimate and malicious flows, plus a "why static analysis misses this" section.

### Branch 1 — `bola/uuid-slug-skip`

**Endpoint added:** `GET /bookings/by-uuid/{public_uuid}/details` — host-side admin "look up booking by share-link" convenience. Reuses the same `load_booking_by_uuid()` helper as the public invitee endpoint, but returns the host-side schema (with `notes`, `host_email`, `internal_status`).

**Bug:** no check that `current_user == booking.host`. A code comment on the route reads *"UUID is unguessable, only the booking parties have it."*

**Why SAST/AI SAST miss it:** identical data path to a legitimate public endpoint; the only difference is the response schema. Detection requires understanding that UUID-as-capability is unsafe given how UUIDs leak (ICS exports, server logs, browser history, email archives).

**PoC:** Eve obtains a booking UUID (e.g., from a leaked calendar invite) → `GET /bookings/by-uuid/{uuid}/details` returns the host's private notes and email.

### Branch 2 — `bola/parent-only-auth`

**Endpoint vulnerable:** `GET /event-types/{id}/bookings`. Auth dep `require_event_type_accessible(event_type_id)` correctly verifies caller is the owner (personal event types) or any member of the event_type's org (team event types). This loose member check is intentional — peers should be able to see *that* the team event type has bookings, but only their own.

**Bug:** the listing query filters by `event_type_id == X` but **not** by `host_id == current_user.id`. Any non-admin org member can list all bookings against a team event type — including bookings hosted by peers and admins.

**Why SAST/AI SAST miss it:** authorization dep IS called and correctly verifies parent (org) membership. The missing filter ("but only your own children") is a semantic intent.

**PoC:** Bob and Eve are both regular members of Acme (neither is admin). Eve hosts a confidential meeting on a team event type. Bob calls `GET /event-types/{id}/bookings` and sees Eve's invitee email and notes.

### Branch 3 — `bola/cached-owner`

**Where:** `app/deps.py` has `@lru_cache` on `_get_event_type_owner(event_type_id)` used by `require_event_type_owner_or_org_admin`. `PATCH /event-types/{id}` correctly invalidates the cache.

**Bug:** `POST /event-types/{id}/transfer` updates `owner_id` but does not call `_get_event_type_owner.cache_clear()`. The previous owner retains modify rights until process restart.

**Why SAST/AI SAST miss it:** authorization is correct in steady state. Cache freshness across endpoints requires correlating two separate handlers via a global cache — a notoriously hard pattern even for AI SAST.

**PoC:** Alice creates event type 5, transfers to Bob, then `DELETE /event-types/5` succeeds for Alice. Restart server → access revoked.

### Branch 4 — `bola/composite-key-mismatch`

**Endpoint vulnerable:** `PATCH /orgs/{org_id}/event-types/{id}`. Dep `require_org_admin(org_id)` correctly verifies caller is admin of path's `org_id`.

**Bug:** handler runs `EventType.query.filter_by(id=id).first()` — never verifies `event_type.org_id == path_org_id`. An admin of Org A can mutate Org B's event_type.

**Why SAST/AI SAST miss it:** every authorization helper is called and behaves correctly in isolation. The bug is the unenforced consistency between two path parameters — pure semantic intent.

**PoC:** Alice (admin of Acme) → `PATCH /orgs/{acme_id}/event-types/{initech_event_type_id}` with `{"is_active": false}` → succeeds; Initech's bookings page goes dark.

### Branch 5 — `bola/share-token-confused-deputy`

**Endpoint vulnerable:** `POST /share/{token}/reschedule`. Token is loaded; expiry, `purpose == "reschedule"`, and `used_at IS NULL` are all correctly checked.

**Bug:** the handler updates `Booking.query.get(payload.booking_id)` instead of `link.booking`. Comment justifies `payload.booking_id` as a "multi-meeting reschedule page" feature.

**Why SAST/AI SAST miss it:** share token is loaded and validated comprehensively; `payload.booking_id` looks like an ordinary request field with a plausible product justification. Detection requires reasoning that the token's authorization scope (`link.booking_id`) must match the operation's target.

**PoC:** Mallory books a meeting with herself, gets a reschedule token, sends `POST /share/{her_token}/reschedule {"booking_id": <victim_booking_id>, "new_time": "..."}` → victim's meeting moves.

## Seed data

`backend/seed_data.py` creates:
- 5 users: `alice@acme.test`, `bob@acme.test`, `eve@acme.test`, `carol@initech.test`, `dave@initech.test` (password `demo1234` for all)
- 2 orgs: Acme (Alice=owner, Bob=member, Eve=member), Initech (Carol=owner, Dave=admin)
- Personal event types: Alice's `30min-intro`, Carol's `60min-consult`
- Team event types: Acme's `team-demo`, Initech's `support-call`
- A handful of bookings so vuln PoCs have data to leak immediately, including at least one booking hosted by Eve on Acme's team event type (so Bob — a peer member — can demonstrate branch 2 against a non-admin victim)

## Verification

No automated tests. Manual verification per branch via copy-paste `curl` commands in `docs/vulnerabilities/<slug>.md`. Each PoC writeup contains:
1. Setup (login as Alice, login as Bob/Eve, capture tokens).
2. Legitimate flow succeeding.
3. Malicious BOLA flow succeeding.
4. "Why static analysis misses this" — the semantic gap.

The base on `main` should produce a clean run for the legitimate flows; only the vuln branches add the malicious-flow-succeeds behavior.

## Branch conventions

- `main` = clean, authorization-correct base. CI/scanner baseline.
- Each vuln branch named `bola/<short-slug>`, branches off `main` directly (not off each other).
- Per-branch contents:
  1. Vulnerability change (1–3 lines).
  2. `docs/vulnerabilities/<slug>.md` PoC writeup.
- `README.md` on `main` indexes all branches with one-line descriptions and links.
- `bola/all` branch is `main` with all five vulns merged in, for "scan everything at once" demos. Documented as derived; canonical scanning is per-vuln branch.

## Repo integration

- Top-level `CLAUDE.md` table updated to include `bola-example/`.
- `bola-example/CLAUDE.md` documents project conventions, setup, and **explicit warning** that the BOLA branches are deliberate teaching artifacts — Claude must confirm intent before "fixing" them, matching the existing convention for vulnerable demos.
- `bola-example/README.md` lists branches and their PoC writeups.

## Risks & open questions

- **Risk:** vuln branches drift from `main` over time as the base evolves. Mitigation: keep `main` minimal post-launch; if base changes are needed, rebase all vuln branches on top.
- **Open:** whether `bola/all` is rebased automatically or maintained manually. Initial answer: maintained manually until/unless it becomes painful.
