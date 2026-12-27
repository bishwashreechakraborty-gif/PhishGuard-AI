"""Authentication routes (register, login, logout) for PHISHGUARD AI."""

from __future__ import annotations

from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError

from app.auth.decorators import is_safe_redirect_url
from app.auth.forms import LoginForm, RegistrationForm
from app.models import User, db

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Register a new standard analyst account with secure password hashing."""
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    form = RegistrationForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        email = form.email.data.strip().lower()

        # Server always forces lowest-privilege 'analyst' role; never trust client role params.
        user = User(username=username, email=email, role="analyst", is_active=True)
        user.set_password(form.password.data)

        try:
            db.session.add(user)
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("An account with those credentials already exists.", "danger")
            return render_template("auth/register.html", form=form), 400

        login_user(user)
        session.permanent = True
        flash(f"Welcome to PHISHGUARD AI, {user.username}! Your analyst workspace is ready.", "success")
        return redirect(url_for("main.dashboard"))

    status_code = 400 if request.method == "POST" else 200
    return render_template("auth/register.html", form=form), status_code


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate an existing user cleanly with safe redirect handling."""
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    form = LoginForm()
    next_url = request.args.get("next") or request.form.get("next")

    if form.validate_on_submit():
        ident = form.identifier.data.strip().lower()
        user = User.query.filter(
            or_(
                func.lower(User.username) == ident,
                func.lower(User.email) == ident,
            )
        ).first()

        if user is None or not user.check_password(form.password.data):
            flash("Invalid username/email or password.", "danger")
            return render_template("auth/login.html", form=form, next_url=next_url), 401

        if not user.is_active:
            flash("This account has been deactivated by an administrator.", "danger")
            return render_template("auth/login.html", form=form, next_url=next_url), 403

        login_user(user, remember=bool(form.remember.data))
        session.permanent = True
        flash(f"Signed in as {user.username}.", "success")

        if is_safe_redirect_url(next_url):
            return redirect(next_url)
        return redirect(url_for("main.dashboard"))

    status_code = 400 if request.method == "POST" else 200
    return render_template("auth/login.html", form=form, next_url=next_url), status_code


@auth_bp.post("/logout")
@login_required
def logout():
    """Terminate the current authenticated user session via CSRF-protected POST."""
    logout_user()
    session.pop("_fresh", None)
    flash("You have been signed out safely.", "info")
    return redirect(url_for("auth.login"))
