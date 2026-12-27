"""Validated authentication and authorization forms powered by Flask-WTF."""

from __future__ import annotations

import re

from flask_wtf import FlaskForm
from sqlalchemy import func
from wtforms import BooleanField, PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Email, EqualTo, Length, Regexp, ValidationError

from app.models import User

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,32}$")


def validate_password_complexity(_form, field) -> None:
    """Enforce baseline cybersecurity password complexity (upper, lower, digit)."""
    pwd = field.data or ""
    if not any(ch.isupper() for ch in pwd):
        raise ValidationError("Password must include at least one uppercase letter.")
    if not any(ch.islower() for ch in pwd):
        raise ValidationError("Password must include at least one lowercase letter.")
    if not any(ch.isdigit() for ch in pwd):
        raise ValidationError("Password must include at least one numeric digit.")


class RegistrationForm(FlaskForm):
    """User registration form with strict lexical, uniqueness, and password checks."""

    username = StringField(
        "Username",
        validators=[
            DataRequired(message="Username is required."),
            Length(min=3, max=32, message="Username must be between 3 and 32 characters."),
            Regexp(
                USERNAME_PATTERN,
                message="Username may contain only letters, numbers, underscores, and hyphens.",
            ),
        ],
    )
    email = StringField(
        "Email Address",
        validators=[
            DataRequired(message="Email address is required."),
            Email(message="Enter a valid email address."),
            Length(max=255, message="Email must be 255 characters or fewer."),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            Length(min=8, max=128, message="Password must be between 8 and 128 characters."),
            validate_password_complexity,
        ],
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(message="Please confirm your password."),
            EqualTo("password", message="Passwords must match."),
        ],
    )
    submit = SubmitField("Create Account")

    def validate_username(self, field) -> None:
        cleaned = (field.data or "").strip()
        existing = User.query.filter(func.lower(User.username) == cleaned.lower()).first()
        if existing is not None:
            raise ValidationError("This username is already registered.")

    def validate_email(self, field) -> None:
        cleaned = (field.data or "").strip().lower()
        existing = User.query.filter(func.lower(User.email) == cleaned).first()
        if existing is not None:
            raise ValidationError("An account with this email already exists.")


class LoginForm(FlaskForm):
    """User login form supporting username or email plus remember-me preference."""

    identifier = StringField(
        "Username or Email",
        validators=[
            DataRequired(message="Username or email is required."),
            Length(min=3, max=255, message="Enter a valid username or email address."),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            Length(min=1, max=128),
        ],
    )
    remember = BooleanField("Keep me signed in on this device")
    submit = SubmitField("Sign In")


class ActionForm(FlaskForm):
    """Lightweight CSRF-protected form for POST actions (logout, admin role toggles)."""

    submit = SubmitField("Confirm")
