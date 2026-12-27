"""Role-based access control and redirect safety helpers for PHISHGUARD AI."""

from __future__ import annotations

from functools import wraps
from urllib.parse import urlsplit

from flask import abort, current_app, jsonify, request
from flask_login import current_user


def is_safe_redirect_url(target: str | None) -> bool:
    """Validate that a post-login redirect target is strictly same-origin relative."""
    if not target or not isinstance(target, str):
        return False
    cleaned = target.strip()
    if not cleaned or cleaned.startswith("//") or "\\" in cleaned:
        return False
    if not cleaned.startswith("/"):
        return False
    parsed = urlsplit(cleaned)
    return parsed.scheme == "" and parsed.netloc == ""


def roles_required(*allowed_roles: str):
    """Enforce authenticated active account and required RBAC role(s)."""

    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated:
                if request.path.startswith("/api") or (
                    request.accept_mimetypes.best == "application/json"
                ):
                    return (
                        jsonify(
                            {
                                "status": "unauthorized",
                                "message": "Authentication required to access this resource.",
                            }
                        ),
                        401,
                    )
                return current_app.login_manager.unauthorized()

            if not getattr(current_user, "is_active", False) or (
                current_user.role not in allowed_roles
            ):
                if request.path.startswith("/api") or (
                    request.accept_mimetypes.best == "application/json"
                ):
                    return (
                        jsonify(
                            {
                                "status": "forbidden",
                                "message": "Insufficient role permissions for this resource.",
                            }
                        ),
                        403,
                    )
                abort(403)

            return func(*args, **kwargs)

        return wrapper

    return decorator
