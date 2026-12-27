"""User SQLAlchemy model for PHISHGUARD AI."""

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from app.models.base import db, utc_now

VALID_ROLES = ("analyst", "admin")


class User(UserMixin, db.Model):
    """Represents a registered PHISHGUARD AI user/analyst account."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(32), nullable=False, default="analyst")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    scans = db.relationship(
        "URLScanHistory",
        back_populates="user",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )

    def set_password(self, raw_password: str) -> None:
        """Hash and store a user password securely (never store plaintext)."""
        if not raw_password or len(raw_password) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        """Verify a plaintext password against the stored hash."""
        if not self.password_hash or not raw_password:
            return False
        return check_password_hash(self.password_hash, raw_password)

    def has_role(self, *roles: str) -> bool:
        """Return True if this active user holds one of the requested roles."""
        return bool(self.is_active and self.role in roles)

    def to_dict(self) -> dict:
        """Serialize non-sensitive user fields."""
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "role": self.role,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:  # pragma: no cover - debug representation
        return f"<User id={self.id} username={self.username!r}>"
