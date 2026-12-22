"""Direct bcrypt password hashing, session helpers, and FastAPI RBAC guards."""
from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Optional

import bcrypt
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import BASE_DIR, get_db
from app.models import User

ROLE_ADMIN = "admin"
ROLE_ACCOUNTANT = "accountant"
ROLE_AUDITOR = "auditor"
VALID_ROLES = (ROLE_ADMIN, ROLE_ACCOUNTANT, ROLE_AUDITOR)

ROLE_LABELS = {
    ROLE_ADMIN: "Admin",
    ROLE_ACCOUNTANT: "Accountant",
    ROLE_AUDITOR: "Auditor (Read-Only)",
}


def get_session_secret() -> str:
    """Return configured secret key or persist a local CSPRNG key across reloads."""
    env_key = os.getenv("LEDGERSYNC_SECRET_KEY")
    if env_key and len(env_key) >= 16:
        return env_key
    key_file = Path(BASE_DIR) / ".ledgersync_secret"
    if key_file.exists():
        stored = key_file.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored
    generated = secrets.token_urlsafe(48)
    try:
        key_file.write_text(generated, encoding="utf-8")
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return generated


def hash_password(plain_password: str) -> str:
    """Hash a password directly with bcrypt (no passlib wrapper)."""
    raw = plain_password.encode("utf-8")
    if len(raw) > 72:
        raise ValueError("Password must be 72 bytes or fewer.")
    return bcrypt.hashpw(raw, bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Constant-time bcrypt password verification."""
    raw = plain_password.encode("utf-8")
    if len(raw) > 72:
        return False
    try:
        return bcrypt.checkpw(raw, hashed_password.encode("utf-8"))
    except ValueError:
        return False


def get_optional_user(request: Request, db: Session = Depends(get_db)) -> Optional[User]:
    """Load the signed-in active user from the HTTP-only session cookie, if present."""
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    user = db.execute(select(User).where(User.id == int(user_id))).scalar_one_or_none()
    if user is None or not user.is_active:
        request.session.clear()
        return None
    return user


def get_current_user(
    request: Request,
    user: Optional[User] = Depends(get_optional_user),
) -> User:
    """Require an authenticated active session."""
    if user is None:
        accept = request.headers.get("accept", "")
        if "application/json" in accept and "text/html" not in accept:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
        raise HTTPException(
            status_code=status.HTTP_303_SEE_OTHER,
            headers={"Location": "/login"},
            detail="Redirecting to login",
        )
    return user


def require_roles(*allowed_roles: str):
    """FastAPI dependency factory enforcing strict server-side RBAC (HTTP 403)."""
    def _guard(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed_roles:
            allowed_str = ", ".join(ROLE_LABELS.get(r, r) for r in allowed_roles)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: {ROLE_LABELS.get(user.role, user.role)} cannot perform this action. Required role: {allowed_str}.",
            )
        return user
    return _guard


require_writer = require_roles(ROLE_ADMIN, ROLE_ACCOUNTANT)
require_admin = require_roles(ROLE_ADMIN)
