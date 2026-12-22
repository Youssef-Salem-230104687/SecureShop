import hmac
import math
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps
from contextlib import closing
from pathlib import Path
from urllib.parse import urlparse

from werkzeug.routing import IntegerConverter, ValidationError

from flask import Flask, abort, flash, jsonify, redirect, render_template, render_template_string, request, send_file, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from security_middleware import request_observation

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "secureshop.db"
LAB_ACCOUNTS = {
    (1, "alice", "alice@example.test"),
    (2, "admin", "admin@example.test"),
    (3, "bob", "bob@example.test"),
}
UPLOAD_DIR, DEMO_DIR = BASE_DIR / "test_files", BASE_DIR / "demo_files"

# [SECURITY-DEFENSE: Security Misconfiguration Prevention]
# [SECURITY-DEFENSE: Secure Session Management]
class DatabaseID(IntegerConverter):
    regex = r"[0-9]{1,19}"

    def to_python(self, value):
        # [SECURITY-DEFENSE: Input validation - Keep URL IDs within SQLite limits]
        if int(value) > 2**63 - 1:
            raise ValidationError()
        return int(value)


app = Flask(__name__)
app.url_map.converters["int"] = DatabaseID
production = os.getenv("FLASK_ENV", "").lower() == "production"
secret = os.getenv("SECRET_KEY", "")
# [SECURITY-DEFENSE: Configuration - Reject short persistent signing keys]
if (production or secret) and len(secret) < 32:
    raise RuntimeError("Configure a random SECRET_KEY of at least 32 characters")
app.config.update(
    SECRET_KEY=secret or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=production,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
    MAX_CONTENT_LENGTH=256 * 1024,
    DEBUG=False,
)


def payload():
    try:
        data = request.get_json() if request.is_json else request.form
    except RecursionError:
        abort(400)
    # [SECURITY-DEFENSE: Input validation - Require an object with scalar fields]
    if not isinstance(data, dict) or any(
        (type(value) not in (str, int, float) and not (key == "items" and isinstance(value, dict)))
        or (type(value) is float and not math.isfinite(value))
        or (isinstance(value, str) and re.search(r"[\ud800-\udfff]", value))
        for key, value in data.items()
    ):
        abort(400)
    return data


def db():
    conn = sqlite3.connect(app.config.get("DATABASE_PATH", str(DB_PATH)), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def now():
    return datetime.now(timezone.utc)

# [SECURITY-DEFENSE: Security Misconfiguration Prevention]
def migrate_database():
    with closing(db()) as conn, conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS newsletter_subscribers (
              id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL,
              coupon_code TEXT NOT NULL, subscribed_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS audit_events (
              id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL, user_id INTEGER,
              detail TEXT, ip TEXT, created_at TEXT NOT NULL);
        """)
        # Ensure coupon columns exist
        columns = {r["name"] for r in conn.execute("PRAGMA table_info(coupons)")}
        for name, definition in {
            "expires_at": "TEXT",
            "max_uses": "INTEGER NOT NULL DEFAULT 1",
            "min_purchase": "REAL NOT NULL DEFAULT 0",
            "usage_count": "INTEGER DEFAULT 0",
        }.items():
            if name not in columns:
                conn.execute(f"ALTER TABLE coupons ADD COLUMN {name} {definition}")
        
        # Ensure user security columns exist
        user_cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)")}
        for name, definition in {
            "verification_attempts": "INTEGER DEFAULT 0",
            "verification_code_expires_at": "TEXT",
            "locked_until": "TEXT",
        }.items():
            if name not in user_cols:
                conn.execute(f"ALTER TABLE users ADD COLUMN {name} {definition}")

        # [SECURITY-DEFENSE: Authentication Bypass Prevention] Upgrade any legacy plaintext passwords
        for user in conn.execute("SELECT id,password_hash FROM users"):
            if not user["password_hash"].startswith(("pbkdf2:", "scrypt:")):
                conn.execute("UPDATE users SET password_hash=? WHERE id=?",
                             (generate_password_hash(user["password_hash"]), user["id"]))
        conn.commit()

# [SECURITY-DEFENSE: Broken Access Control Prevention]
# [SECURITY-DEFENSE: Secure Session Management]
def current_user():
    if not session.get("user_id"):
        return None
    with closing(db()) as conn, conn:
        return conn.execute("SELECT * FROM users WHERE id=? AND is_verified=1", (session["user_id"],)).fetchone()

# [SECURITY-DEFENSE: Sensitive Information Protection]
# [SECURITY-DEFENSE: Audit Accountability - Authenticated Actor Observation]
def audit(event, user_id=None, detail=""):
    obs = request_observation(user_id=user_id)
    with closing(db()) as conn, conn:
        conn.execute("INSERT INTO audit_events(event,user_id,detail,ip,created_at) VALUES (?,?,?,?,?)",
                     (event, user_id, (detail or "")[:500], obs["ip"], now().isoformat()))
        conn.commit()

# [SECURITY-DEFENSE: Broken Access Control Prevention]
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user():
            flash("Please sign in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped

# [SECURITY-DEFENSE: Broken Access Control Prevention]
# [SECURITY-DEFENSE: Privilege Escalation Prevention]
def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user:
            if request.path.startswith("/api/"):
                return jsonify(error="Not authenticated"), 401
            flash("Please sign in to continue.", "warning")
            return redirect(url_for("login"))
        if user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped

# [SECURITY-DEFENSE: Business Logic Protection]
def money(raw):
    try:
        value = float(raw)
    except (TypeError, ValueError, OverflowError):
        raise ValueError("Enter a valid amount.")
    if not math.isfinite(value) or value > 1_000_000:
        raise ValueError("Enter an amount between 0 and 1,000,000.")
    return round(value, 2)

# [SECURITY-DEFENSE: Business Logic Protection]
def positive_int(raw, label="quantity", maximum=999):
    try:
        # [SECURITY-DEFENSE: Input validation - No coercion of fractions or booleans]
        if type(raw) not in (str, int) or not re.fullmatch(r"[1-9][0-9]{0,18}", str(raw)):
            raise ValueError
        number = int(raw)
    except (TypeError, ValueError, OverflowError):
        raise ValueError(f"Enter a valid {label}.")
    if not 1 <= number <= maximum:
        raise ValueError(f"{label.capitalize()} must be between 1 and {maximum}.")
    return number

# [SECURITY-DEFENSE: XSS Prevention]
# [SECURITY-DEFENSE: Input Validation]
def validate_email(email):
    if not isinstance(email, str):
        raise ValueError("Invalid email")
    email = email.strip().lower()
    if not re.fullmatch(r"[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+", email):
        raise ValueError("Enter a valid email address.")
    if len(email) > 120:
        raise ValueError("Email address is too long.")
    return email

# [SECURITY-DEFENSE: XSS Prevention]
# [SECURITY-DEFENSE: Input Validation]
def validate_username(username):
    if not isinstance(username, str):
        raise ValueError("Invalid username")
    username = username.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        raise ValueError("Username must be 3–32 letters, numbers, dots, dashes, or underscores.")
    return username

# [SECURITY-DEFENSE: Open Redirect Prevention]
def safe_redirect_url(target):
    if not target or not isinstance(target, str):
        return "/"
    # [SECURITY-DEFENSE: Redirect - Reject encoded path separators and controls]
    if "%" in target.split("?")[0] or re.search(r"[\x00-\x20\x7f]", target):
        return "/"
    # Reject absolute URLs, scheme-relative URLs, Windows UNC paths, or backslashes
    if not target.startswith("/") or target.startswith("//") or target.startswith("/\\"):
        return "/"
    if "\\" in target or ":" in target:
        return "/"
    try:
        parsed = urlparse(target)
        if parsed.scheme or parsed.netloc:
            return "/"
    except Exception:
        return "/"
    return target

# [SECURITY-DEFENSE: Brute Force Prevention]
def auth_transaction(conn):
    # [SECURITY-DEFENSE: Rate limiting - Serialize admission across workers]
    conn.execute("BEGIN IMMEDIATE")
    conn.execute("CREATE TABLE IF NOT EXISTS attempts(kind TEXT, subject TEXT, stamp REAL)")
    conn.execute("CREATE INDEX IF NOT EXISTS by_subject ON attempts(kind, subject)")
    conn.execute("CREATE INDEX IF NOT EXISTS by_time ON attempts(stamp)")
    conn.execute("""CREATE TABLE IF NOT EXISTS challenges(
        nonce TEXT PRIMARY KEY, uid INTEGER, email TEXT, code TEXT, expires REAL, failures INTEGER)""")
    stamp = now().timestamp()
    conn.execute("DELETE FROM attempts WHERE stamp<=?", (stamp - 900,))
    conn.execute("DELETE FROM challenges WHERE expires<=?", (stamp,))


def limited(conn, kind, subject, maximum):
    count = conn.execute("SELECT count(*) FROM attempts WHERE kind=? AND subject=?",
                         (kind, subject)).fetchone()[0]
    if count >= maximum:
        return True
    conn.execute("INSERT INTO attempts VALUES (?,?,?)", (kind, subject, now().timestamp()))
    return False


def cart_items(conn=None):
    cart = session.get("cart", {})
    try:
        # [SECURITY-DEFENSE: Cart - Recheck legacy cart entries before checkout]
        ids = [positive_int(k, "product", 2**63-1) for k in cart]
        for value in cart.values():
            positive_int(value)
    except (ValueError, TypeError):
        session["cart"] = {}
        return []
    if not ids:
        return []
    close, conn = conn is None, conn or db()
    try:
        # [SECURITY-DEFENSE: SQL Injection Prevention - Parameterized query for integer IDs]
        placeholders = ",".join("?" for _ in ids)
        products = {p["id"]: p for p in conn.execute(
            f"SELECT * FROM products WHERE id IN ({placeholders})", ids)}
        return [(products[pid], int(cart[str(pid)])) for pid in ids if pid in products]
    finally:
        if close:
            conn.close()

# [SECURITY-DEFENSE: Business Logic Protection]
# [SECURITY-DEFENSE: SQL Injection Prevention]
def utc_expiry(raw):
    date = datetime.fromisoformat(raw)
    return date if date.tzinfo else date.replace(tzinfo=timezone.utc)


def eligible_coupon(conn, raw_code, user, subtotal):
    if raw_code is not None and not isinstance(raw_code, str):
        raise ValueError("Invalid coupon")
    code = (raw_code or "").strip().upper()
    if not code:
        return None, None
    coupon = conn.execute("SELECT * FROM coupons WHERE code=?", (code,)).fetchone()
    if not coupon:
        return None, "This coupon is not eligible for this order."
    expiry = coupon["expires_at"]
    try:
        expired = bool(expiry) and utc_expiry(expiry) <= now()
    except ValueError:
        expired = True
    assigned = bool(coupon["assigned_email"]) and coupon["assigned_email"].lower() != user["email"].lower()
    usage_count = coupon["usage_count"] if "usage_count" in coupon.keys() else 0
    if (expired or assigned or coupon["is_used"] or usage_count is None
            or not 0 <= usage_count < coupon["max_uses"] or not 0 <= coupon["min_purchase"] <= subtotal
            or not 1 <= coupon["discount_percent"] <= 100):
        return None, "This coupon is not eligible for this order."
    return coupon, None

# [SECURITY-DEFENSE: CSRF Protection]

@app.before_request
def csrf_protection():
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        # [SECURITY-DEFENSE: Configuration - Require delivery before starting account changes]
        if (production and request.endpoint in {"login", "register", "profile", "api_profile_update"}
                and not callable(app.config.get("CODE_SENDER"))):
            abort(503)
        # [SECURITY-DEFENSE: CSRF - Protect every mutation]
        token = request.form.get("csrf_token", "") or request.headers.get("X-CSRFToken", "")
        expected = session.get("csrf_token", "")
        if not token or not token.isascii() or not expected or not hmac.compare_digest(token, expected):
            abort(400)

# [SECURITY-DEFENSE: Security Misconfiguration Prevention]
# [SECURITY-DEFENSE: XSS Prevention]
@app.after_request
def set_security_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-XSS-Protection"] = "0"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
        "style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self' https://cdn.jsdelivr.net; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self';"
    )
    if production:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response

# [SECURITY-DEFENSE: CSRF Protection]
# [SECURITY-DEFENSE: Secure Session Management]
@app.context_processor
def context():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    cart = session.get("cart", {})
    return {"current_user": current_user(), "csrf_token": session["csrf_token"],
            "cart_count": sum(int(v) for v in cart.values() if str(v).isdigit())}

# [SECURITY-DEFENSE: SQL Injection Prevention]
@app.route("/")
def index():
    with closing(db()) as conn, conn:
        products = conn.execute("SELECT * FROM products WHERE stock > 0 ORDER BY id LIMIT 4").fetchall()
    return render_template("index.html", products=products)

# [SECURITY-DEFENSE: SQL Injection Prevention]
# [SECURITY-DEFENSE: XSS Prevention]
@app.route("/products")
def products():
    query = request.args.get("q", "").strip()
    with closing(db()) as conn, conn:
        if query:
            like = f"%{query}%"
            # [SECURITY-DEFENSE: SQL Injection Prevention - Parameterized LIKE queries]
            rows = conn.execute("SELECT * FROM products WHERE name LIKE ? OR description LIKE ? ORDER BY name", (like, like)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM products ORDER BY name").fetchall()
    return render_template("products.html", products=rows, query=query)

# [SECURITY-DEFENSE: SQL Injection Prevention]
@app.route("/product/<int:product_id>")
def product_detail(product_id):
    with closing(db()) as conn, conn:
        product = conn.execute("SELECT * FROM products WHERE id=?", (product_id,)).fetchone()
        reviews = conn.execute("SELECT r.*,u.username FROM reviews r LEFT JOIN users u ON u.id=r.user_id WHERE r.product_id=? ORDER BY r.id DESC", (product_id,)).fetchall()
    if not product:
        abort(404)
    return render_template("product.html", product=product, reviews=reviews)

# [SECURITY-DEFENSE: XSS Prevention]
# [SECURITY-DEFENSE: SQL Injection Prevention]
# [SECURITY-DEFENSE: Broken Access Control Prevention]
# [SECURITY-DEFENSE: CSRF Protection]
@app.route("/product/<int:product_id>/review", methods=["POST"])
@login_required
def review(product_id):
    body = request.form.get("body", "").strip()
    if not 1 <= len(body) <= 1000:
        flash("Reviews must be between 1 and 1,000 characters.", "danger")
    else:
        with closing(db()) as conn, conn:
            if not conn.execute("SELECT 1 FROM products WHERE id=?", (product_id,)).fetchone():
                abort(404)
            # [SECURITY-DEFENSE: SQL Injection Prevention]
            # [SECURITY-DEFENSE: IDOR Prevention - Authenticated user ID bound server-side]
            conn.execute("INSERT INTO reviews(product_id,user_id,body,created_at) VALUES (?,?,?,?)",
                         (product_id, current_user()["id"], body, now().isoformat()))
            conn.commit()
        flash("Thanks for sharing your review.", "success")
    return redirect(url_for("product_detail", product_id=product_id))

# [SECURITY-DEFENSE: Authentication Bypass Prevention]
# [SECURITY-DEFENSE: Account Verification Bypass Prevention]
# [SECURITY-DEFENSE: Privilege Escalation Prevention]
# [SECURITY-DEFENSE: Sensitive Information Protection]
# [SECURITY-DEFENSE: CSRF Protection]
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        try:
            username = validate_username(request.form.get("username"))
            email = validate_email(request.form.get("email"))
            password = request.form.get("password", "")
            if len(password) < 10 or not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
                raise ValueError("Use a password of at least 10 characters with letters and numbers.")
            
            # [SECURITY-DEFENSE: Account Verification Bypass Prevention - Cryptographically secure code and expiration]
            confirmation_code = secrets.token_urlsafe(18)
            code_expires = (now() + timedelta(minutes=30)).isoformat()
            
            # [SECURITY-DEFENSE: Privilege Escalation Prevention - Role hardcoded to 'user', credit to 500.0, is_verified to 0]
            with closing(db()) as conn, conn:
                conn.execute(
                    "INSERT INTO users(username,email,password_hash,role,is_verified,verification_code,store_credit,failed_attempts,device_id,verification_attempts,verification_code_expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (username, email, generate_password_hash(password), "user", 0, stored_code(email, confirmation_code), 500.0, 0, "", 0, code_expires)
                )
                conn.commit()
            
            deliver(email, confirmation_code)
            flash("Your account was created. Enter your one-time confirmation code.", "success")
            return redirect(url_for("verify", email=email))
        except (ValueError, sqlite3.IntegrityError) as exc:
            # [SECURITY-DEFENSE: Sensitive Information Protection - Generic collision error]
            flash("That username or email is already unavailable." if isinstance(exc, sqlite3.IntegrityError) else str(exc), "danger")
    return render_template("register.html")

# [SECURITY-DEFENSE: Account Verification Bypass Prevention]
# [SECURITY-DEFENSE: Brute Force Prevention]
# [SECURITY-DEFENSE: CSRF Protection]
@app.route("/api/verify", methods=["POST"])
@app.route("/verify", methods=["GET", "POST"])
def verify():
    api = request.path.startswith("/api/")
    email = request.args.get("email", "")
    if request.method == "GET":
        return render_template("verify.html", email=email)
    data = payload()
    email = str(data.get("email", email)).strip().lower()
    code = data.get("code", "")
    message = "That confirmation code is invalid or has already been used."
    status = 400
    with closing(db()) as conn, conn:
        auth_transaction(conn)
        if limited(conn, "activation", request.remote_addr, 15):
            abort(429)
        user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        # [SECURITY-DEFENSE: Activation - Require a live unused account code]
        if user and user["is_verified"]:
            message = "Your account is already confirmed."
        elif user and (user["verification_attempts"] or 0) >= 5:
            message, status = "Too many failed confirmation attempts.", 429
        elif user:
            try:
                live = datetime.fromisoformat(user["verification_code_expires_at"]) > now()
            except (ValueError, TypeError):
                live = False
            if not live:
                message = "That confirmation code has expired."
            elif (isinstance(code, str) and code and code.isascii() and user["verification_code"]
                  and hmac.compare_digest(stored_code(email, code), user["verification_code"])):
                conn.execute("""UPDATE users SET is_verified=1, verification_code=NULL,
                    verification_attempts=0, verification_code_expires_at=NULL WHERE id=?""", (user["id"],))
                if api:
                    return jsonify(success=True)
                flash("Your account is confirmed. You can now sign in.", "success")
                return redirect(url_for("login"))
            else:
                conn.execute("UPDATE users SET verification_attempts=coalesce(verification_attempts,0)+1 WHERE id=?", (user["id"],))
    if api:
        return jsonify(error="Invalid confirmation code"), status
    flash(message, "danger")
    return render_template("verify.html", email=email), status


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    audit("logout", current_user()["id"])
    # [SECURITY-DEFENSE: Session Management - Discard all prior session state]
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("index"))

# [SECURITY-DEFENSE: IDOR Prevention]
# [SECURITY-DEFENSE: Privilege Escalation Prevention]
# [SECURITY-DEFENSE: CSRF Protection]
# [SECURITY-DEFENSE: Broken Access Control Prevention]
@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    user = current_user()
    if request.method == "POST":
        try:
            # [SECURITY-DEFENSE: Privilege Escalation Prevention - Ignore client role and verification fields]
            username = validate_username(request.form.get("username"))
            email = validate_email(request.form.get("email"))
            # [SECURITY-DEFENSE: Privilege Escalation - Never update role through profile edits]
            if save_profile(user, username, email):
                return redirect(url_for("verify", email=email))
            flash("Your profile has been updated.", "success")
            return redirect(url_for("profile"))
        except (ValueError, sqlite3.IntegrityError) as exc:
            flash("That username or email is already unavailable." if isinstance(exc, sqlite3.IntegrityError) else str(exc), "danger")
    with closing(db()) as conn, conn:
        orders = conn.execute("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC LIMIT 5", (user["id"],)).fetchall()
    return render_template("profile.html", user=current_user(), orders=orders)

# [SECURITY-DEFENSE: Business Logic Protection]
@app.route("/cart")
def cart():
    items = cart_items()
    return render_template("cart.html", items=items, total=sum(p["price"] * q for p, q in items))

# [SECURITY-DEFENSE: Business Logic Protection]
# [SECURITY-DEFENSE: CSRF Protection]
@app.route("/cart/add", methods=["POST"])
def cart_add():
    try:
        change_cart(request.form, "add")
        flash("Added to your cart.", "success")
    except ValueError:
        flash("Choose a valid quantity for an available product.", "danger")
    return redirect(safe_redirect_url(request.referrer))


@app.route("/cart/update", methods=["POST"])
def cart_update():
    try:
        change_cart(request.form, "update", allow_remove=True)
        flash("Your cart has been updated.", "success")
    except ValueError:
        flash("Cart quantities must be between zero and the available stock.", "danger")
    return redirect(url_for("cart"))


def change_cart(data, action, allow_remove=False):
    # [SECURITY-DEFENSE: Cart - Stage the entire update before changing the signed session]
    cart = dict(session.get("cart", {}))
    if action == "update":
        if not isinstance(data.get("items", {}), dict):
            raise ValueError
        changes = list(data.get("items", {}).items())
        changes.extend((key.split("_", 1)[1], value) for key, value in data.items()
                       if key.startswith(("qty_", "product_")))
    else:
        changes = [(data.get("product_id"), data.get("quantity", 1 if action == "add" else None))]
    if not changes or len(changes) > 100:
        raise ValueError
    seen = set()
    with closing(db()) as conn:
        for raw, value in changes:
            pid = str(positive_int(raw, "product", 2**63-1))
            if pid in seen:
                raise ValueError
            seen.add(pid)
            if allow_remove and value == "0":
                cart.pop(pid, None)
                continue
            quantity = positive_int(value)
            if action == "add":
                quantity += int(cart.get(pid, 0))
            product = conn.execute("SELECT stock FROM products WHERE id=?", (pid,)).fetchone()
            if not product or quantity > min(999, product["stock"]):
                raise ValueError
            cart[pid] = quantity
    if len(cart) > 100:
        raise ValueError
    session["cart"] = cart
    return cart


@app.route("/cart/remove", methods=["POST"])
def cart_remove():
    cart = session.get("cart", {})
    cart.pop(request.form.get("product_id", ""), None)
    session["cart"] = cart
    flash("Item removed from your cart.", "success")
    return redirect(url_for("cart"))

# [SECURITY-DEFENSE: Business Logic Protection]
# [SECURITY-DEFENSE: Broken Access Control Prevention]
# [SECURITY-DEFENSE: CSRF Protection]
@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    return process_checkout(api=False)


def process_checkout(api):
    user = current_user()
    if request.method == "POST":
        coupon_code = payload().get("coupon")
        try:
            with closing(db()) as conn, conn:
                # [SECURITY-DEFENSE: Business Logic Protection - Atomic transaction prevents race conditions and double spending]
                conn.execute("BEGIN IMMEDIATE")
                fresh_user = conn.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
                items = cart_items(conn)
                if not fresh_user or not fresh_user["is_verified"]:
                    abort(401)
                if not items or len(items) != len(session["cart"]):
                    raise ValueError("Your cart is empty.")
                
                # [SECURITY-DEFENSE: Business Logic Protection - Server-side price calculation directly from database]
                subtotal = round(sum(p["price"] * q for p, q in items), 2)
                for product, quantity in items:
                    if (not 1 <= quantity <= min(999, product["stock"])
                            or not 0 < product["price"] <= 1000000):
                        raise ValueError(f"{product['name']} no longer has enough stock.")
                
                coupon, coupon_error = eligible_coupon(conn, coupon_code, fresh_user, subtotal)
                if coupon_error:
                    raise ValueError(coupon_error)
                
                discount = round(subtotal * coupon["discount_percent"] / 100, 2) if coupon else 0
                total = round(subtotal - discount, 2)
                
                # [SECURITY-DEFENSE: Business Logic Protection - Verify store credit sufficiency]
                if not math.isfinite(fresh_user["store_credit"]) or round(fresh_user["store_credit"], 2) < total:
                    raise ValueError("Your store credit is insufficient for this order.")
                
                order_id = conn.execute(
                    "INSERT INTO orders(user_id,total_amount,coupon_used,status,created_at) VALUES (?,?,?,?,?)",
                    (user["id"], total, coupon["code"] if coupon else "", "paid", now().isoformat())
                ).lastrowid
                
                for product, quantity in items:
                    conn.execute(
                        "INSERT INTO order_items(order_id,product_id,quantity,unit_price) VALUES (?,?,?,?)",
                        (order_id, product["id"], quantity, product["price"])
                    )
                    conn.execute("UPDATE products SET stock=stock-? WHERE id=?", (quantity, product["id"]))
                
                # [SECURITY-DEFENSE: Business Logic Protection - Atomic coupon redemption check]
                if coupon and conn.execute(
                    "UPDATE coupons SET usage_count=usage_count+1,is_used=CASE WHEN usage_count+1>=max_uses THEN 1 ELSE 0 END WHERE id=? AND usage_count<max_uses",
                    (coupon["id"],)
                ).rowcount != 1:
                    raise ValueError("That coupon was just redeemed. Please review your order.")
                
                conn.execute("UPDATE users SET store_credit=round(store_credit-?,2) WHERE id=?", (total, user["id"]))
                conn.execute("INSERT INTO audit_events(event,user_id,detail,ip,created_at) VALUES (?,?,?,?,?)",
                             ("order_created", user["id"], f"order={order_id}; total={total:.2f}",
                              request.remote_addr, now().isoformat()))
                conn.commit()

            session["cart"] = {}
            if api:
                return jsonify(success=True, order_id=order_id, total=total)
            flash("Your order has been placed and paid with store credit.", "success")
            return redirect(url_for("order_detail", order_id=order_id))
        except (ValueError, sqlite3.Error) as exc:
            if api:
                return jsonify(error="Order could not be completed"), 400
            flash(str(exc) if isinstance(exc, ValueError) else "We could not complete your order. Please try again.", "danger")
    items = cart_items()
    return render_template("checkout.html", items=items, subtotal=round(sum(p["price"] * q for p, q in items), 2))

# [SECURITY-DEFENSE: Broken Access Control Prevention]
# [SECURITY-DEFENSE: IDOR Prevention]
@app.route("/orders")
@login_required
def orders():
    with closing(db()) as conn, conn:
        rows = conn.execute("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC", (current_user()["id"],)).fetchall()
    return render_template("orders.html", orders=rows)

# [SECURITY-DEFENSE: Broken Access Control Prevention]
# [SECURITY-DEFENSE: IDOR Prevention]
@app.route("/orders/<int:order_id>")
@login_required
def order_detail(order_id):
    user = current_user()
    with closing(db()) as conn, conn:
        # [SECURITY-DEFENSE: IDOR Prevention - Ownership strictly verified against current session user]
        if user["role"] == "admin":
            order = conn.execute("SELECT orders.*,users.username FROM orders JOIN users ON users.id=orders.user_id WHERE orders.id=?", (order_id,)).fetchone()
        else:
            order = conn.execute("SELECT orders.*,users.username FROM orders JOIN users ON users.id=orders.user_id WHERE orders.id=? AND orders.user_id=?", (order_id, user["id"])).fetchone()
        items = conn.execute("SELECT oi.*,p.name FROM order_items oi JOIN products p ON p.id=oi.product_id WHERE oi.order_id=?", (order_id,)).fetchall() if order else []
    if not order:
        abort(404)
    return render_template("order.html", order=order, items=items)

# [SECURITY-DEFENSE: Business Logic Protection]
# [SECURITY-DEFENSE: CSRF Protection]
@app.route("/newsletter", methods=["GET", "POST"])
def newsletter():
    if request.method == "POST":
        try:
            email = validate_email(request.form.get("email"))
            viewer = current_user()
            own = viewer and viewer["email"] == email
            with closing(db()) as conn, conn:
                existing = conn.execute("SELECT coupon_code FROM newsletter_subscribers WHERE email=?", (email,)).fetchone()
                if existing:
                    flash(f"Your welcome coupon is {existing['coupon_code']}." if own else "Subscription recorded.", "info")
                else:
                    code = "NEWS" + secrets.token_hex(4).upper()
                    conn.execute("INSERT INTO coupons(code,discount_percent,is_used,usage_count,assigned_email,expires_at,max_uses,min_purchase) VALUES (?,?,0,0,?,?,?,?)",
                        (code, 10, email, (now() + timedelta(days=30)).isoformat(), 1, 0))
                    conn.execute("INSERT INTO newsletter_subscribers(email,coupon_code,subscribed_at) VALUES (?,?,?)", (email, code, now().isoformat()))
                    conn.commit()
                    flash(f"Your 10% welcome coupon is {code}." if own else "Sign in with this address and resubmit to see your 10% welcome coupon.", "success")
            return redirect(url_for("newsletter"))
        except ValueError as exc:
            flash(str(exc), "danger")
    return render_template("newsletter.html")

# [SECURITY-DEFENSE: Broken Access Control Prevention]
# [SECURITY-DEFENSE: Privilege Escalation Prevention]
# [SECURITY-DEFENSE: SQL Injection Prevention]
@app.route("/admin")
@admin_required
def admin():
    # [SECURITY-DEFENSE: SQL Injection Prevention - Hardcoded allowlist mapping without string formatting]
    ALLOWED_STAT_QUERIES = {
        "users": "SELECT COUNT(*) AS c FROM users",
        "orders": "SELECT COUNT(*) AS c FROM orders",
        "products": "SELECT COUNT(*) AS c FROM products",
    }
    with closing(db()) as conn, conn:
        stats = {key: conn.execute(query).fetchone()["c"] for key, query in ALLOWED_STAT_QUERIES.items()}
    return render_template("admin.html", stats=stats)

# [SECURITY-DEFENSE: Broken Access Control Prevention]
# [SECURITY-DEFENSE: Sensitive Information Protection]
@app.route("/admin/users")
@admin_required
def admin_users():
    with closing(db()) as conn, conn:
        # [SECURITY-DEFENSE: Sensitive Information Protection - Omit password hashes from user management view]
        users = conn.execute("SELECT id,username,email,role,is_verified,store_credit FROM users ORDER BY id").fetchall()
    return render_template("admin_users.html", users=users)

# [SECURITY-DEFENSE: Broken Access Control Prevention]
# [SECURITY-DEFENSE: Privilege Escalation Prevention]
# [SECURITY-DEFENSE: CSRF Protection]
@app.route("/admin/users/<int:user_id>", methods=["POST"])
@admin_required
def admin_user_update(user_id):
    try:
        role = request.form.get("role")
        credit = money(request.form.get("store_credit"))
        if role not in {"user", "admin"}:
            raise ValueError("Choose a valid role.")
        # [SECURITY-DEFENSE: Privilege Escalation Prevention - Admin cannot demote self]
        if user_id == current_user()["id"] and role != "admin":
            raise ValueError("You cannot remove your own administrator access.")
        with closing(db()) as conn, conn:
            conn.execute("UPDATE users SET role=?,store_credit=?,is_verified=? WHERE id=?",
                         (role, credit, 1 if request.form.get("is_verified") else 0, user_id))
            conn.commit()
        flash("User account updated.", "success")
    except ValueError as exc:
        flash(str(exc), "danger")
    return redirect(url_for("admin_users"))

# [SECURITY-DEFENSE: Business Logic Protection]
# [SECURITY-DEFENSE: Input Validation]
def admin_data():
    data = payload()
    for key in ("name", "description", "image_filename", "code", "email", "expires_at"):
        if key in data and not isinstance(data[key], str):
            abort(400)
    return data


def product_values():
    data = admin_data()
    name = (data.get("name") or "").strip()
    description = (data.get("description") or "").strip()
    if not name or len(name) > 120 or len(description) > 2000:
        raise ValueError("Use a product name and a description within the allowed length.")
    try:
        stock = 0 if str(data.get("stock")) == "0" else positive_int(data.get("stock"), "stock", 100000)
    except (TypeError, ValueError, OverflowError):
        raise ValueError("Enter a valid stock quantity.")
    if not 0 <= stock <= 100000:
        raise ValueError("Stock must be between 0 and 100,000.")
    price = money(data.get("price"))
    if price <= 0:
        raise ValueError("Price must be greater than zero.")
    return name, description, price, stock, secure_filename(data.get("image_filename", ""))

# [SECURITY-DEFENSE: Broken Access Control Prevention]
# [SECURITY-DEFENSE: CSRF Protection]
@app.route("/admin/products", methods=["GET", "POST"])
@admin_required
def admin_products():
    if request.method == "POST":
        try:
            with closing(db()) as conn, conn:
                conn.execute("INSERT INTO products(name,description,price,stock,image_filename) VALUES (?,?,?,?,?)", product_values())
                conn.commit()
            flash("Product created.", "success")
        except ValueError as exc:
            flash(str(exc), "danger")
    with closing(db()) as conn, conn:
        rows = conn.execute("SELECT * FROM products ORDER BY id DESC").fetchall()
    return render_template("admin_products.html", products=rows)

# [SECURITY-DEFENSE: Broken Access Control Prevention]
# [SECURITY-DEFENSE: CSRF Protection]
@app.route("/admin/products/<int:product_id>", methods=["POST"])
@admin_required
def admin_product_update(product_id):
    try:
        with closing(db()) as conn, conn:
            conn.execute("UPDATE products SET name=?,description=?,price=?,stock=?,image_filename=? WHERE id=?", (*product_values(), product_id))
            conn.commit()
        flash("Product updated.", "success")
    except ValueError as exc:
        flash(str(exc), "danger")
    return redirect(url_for("admin_products"))

# [SECURITY-DEFENSE: Broken Access Control Prevention]
# [SECURITY-DEFENSE: CSRF Protection]
@app.route("/admin/products/<int:product_id>/delete", methods=["POST"])
@admin_required
def admin_product_delete(product_id):
    try:
        with closing(db()) as conn, conn:
            conn.execute("DELETE FROM products WHERE id=?", (product_id,))
            conn.commit()
        flash("Product removed.", "success")
    except sqlite3.IntegrityError:
        flash("This product is retained because it appears in an order history.", "warning")
    return redirect(url_for("admin_products"))

# [SECURITY-DEFENSE: Business Logic Protection]
# [SECURITY-DEFENSE: Input Validation]
def coupon_values():
    data = admin_data()
    code = (data.get("code") or "").strip().upper()
    if not re.fullmatch(r"[A-Z0-9_-]{4,32}", code):
        raise ValueError("Coupon codes use 4–32 uppercase letters, numbers, dashes, or underscores.")
    email = (data.get("email") or "").strip().lower()
    expiry = (data.get("expires_at") or "").strip()
    if email:
        email = validate_email(email)
    if expiry:
        expiry = utc_expiry(expiry).isoformat()
    return code, positive_int(data.get("discount"), "discount", 100), email, expiry, positive_int(data.get("max_uses", 1), "maximum uses", 100000), money(data.get("min_purchase", 0))

# [SECURITY-DEFENSE: Broken Access Control Prevention]
# [SECURITY-DEFENSE: CSRF Protection]
@app.route("/admin/coupons", methods=["GET", "POST"])
@admin_required
def admin_coupons():
    if request.method == "POST":
        try:
            code, discount, email, expiry, maximum, minimum = coupon_values()
            with closing(db()) as conn, conn:
                conn.execute("INSERT INTO coupons(code,discount_percent,is_used,usage_count,assigned_email,expires_at,max_uses,min_purchase) VALUES (?,?,0,0,?,?,?,?)", (code, discount, email, expiry, maximum, minimum))
                conn.commit()
            flash("Coupon created.", "success")
        except (ValueError, sqlite3.IntegrityError) as exc:
            flash("Coupon code already exists." if isinstance(exc, sqlite3.IntegrityError) else str(exc), "danger")
    with closing(db()) as conn, conn:
        rows = conn.execute("SELECT * FROM coupons ORDER BY id DESC").fetchall()
    return render_template("admin_coupons.html", coupons=rows)

# [SECURITY-DEFENSE: Broken Access Control Prevention]
# [SECURITY-DEFENSE: CSRF Protection]
@app.route("/admin/coupons/<int:coupon_id>", methods=["POST"])
@admin_required
def admin_coupon_update(coupon_id):
    try:
        code, discount, email, expiry, maximum, minimum = coupon_values()
        with closing(db()) as conn, conn:
            conn.execute("UPDATE coupons SET code=?,discount_percent=?,assigned_email=?,expires_at=?,max_uses=?,min_purchase=?,is_used=CASE WHEN usage_count>=? THEN 1 ELSE 0 END WHERE id=?", (code, discount, email, expiry, maximum, minimum, maximum, coupon_id))
            conn.commit()
        flash("Coupon updated.", "success")
    except (ValueError, sqlite3.IntegrityError) as exc:
        flash("Coupon code already exists." if isinstance(exc, sqlite3.IntegrityError) else str(exc), "danger")
    return redirect(url_for("admin_coupons"))

# [SECURITY-DEFENSE: Broken Access Control Prevention]
# [SECURITY-DEFENSE: CSRF Protection]
@app.route("/admin/coupons/<int:coupon_id>/delete", methods=["POST"])
@admin_required
def admin_coupon_delete(coupon_id):
    with closing(db()) as conn, conn:
        conn.execute("DELETE FROM coupons WHERE id=?", (coupon_id,))
        conn.commit()
    flash("Coupon removed.", "success")
    return redirect(url_for("admin_coupons"))

# [SECURITY-DEFENSE: File Security - Path Traversal Prevention]
def safe_file(directory, name):
    candidate = (directory / secure_filename(name)).resolve()
    if candidate.parent != directory.resolve() or not candidate.is_file():
        abort(404)
    return candidate

@app.route("/files")
def files():
    return send_file(safe_file(UPLOAD_DIR, request.args.get("name", "")))

@app.route("/download")
def download():
    return send_file(safe_file(DEMO_DIR, request.args.get("name", "")))

# [SECURITY-DEFENSE: Sensitive Information Protection]
# [SECURITY-DEFENSE: Security Misconfiguration Prevention]
@app.errorhandler(400)
def bad_request(error):
    if request.path.startswith("/api/"):
        return jsonify(error="Invalid request"), 400
    return render_template("error.html", title="Request could not be completed", message="Your request was invalid or your form expired. Please go back and try again."), 400

@app.errorhandler(403)
def forbidden(error):
    return render_template("error.html", title="Access denied", message="You do not have permission to view this page."), 403

@app.errorhandler(404)
def not_found(error):
    return render_template("error.html", title="Page not found", message="The page or item you requested is unavailable."), 404

@app.errorhandler(500)
def internal_error(error):
    if request.path.startswith("/api/"):
        return jsonify(error="Internal server error"), 500
    return render_template("error.html", title="Something went wrong", message="Please try again in a moment."), 500

# [SECURITY-DEFENSE: Authentication - Perform a password hash check even for unknown users]
_DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(32))


@app.route("/login/debug", methods=["GET", "POST"])
@app.route("/api/login", methods=["POST"])
@app.route("/login/quick", methods=["POST"])
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")
    data = payload()
    api = request.path in ("/api/login", "/login/quick")
    username, password = data.get("username", ""), data.get("password", "")
    if not isinstance(username, str) or not isinstance(password, str) or len(username) > 256:
        abort(400)
    username = username.strip()
    ip = request.remote_addr or "local"
    with closing(db()) as conn, conn:
        auth_transaction(conn)
        # [SECURITY-DEFENSE: Brute force - Shared IP and identity budgets including unknown names]
        user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if (limited(conn, "login-ip", ip, 15) or limited(conn, "login", username, 5)
                or (user and user["locked_until"] and user["locked_until"] > now().isoformat())):
            if api:
                return jsonify(error="Temporarily locked"), 429
            flash("Sign-in temporarily locked. Try again later.", "danger")
            return render_template("login.html"), 429
        valid = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, password)
        if not valid or not user or not password:
            if user:
                failures = 1 if user["locked_until"] else (user["failed_attempts"] or 0) + 1
                until = (now() + timedelta(minutes=15)).isoformat() if failures >= 5 else None
                conn.execute("UPDATE users SET failed_attempts=?,locked_until=? WHERE id=?", (failures, until, user["id"]))
            conn.commit()
            audit("failed_login", None, username)
            if api:
                return jsonify(error="Invalid credentials"), 401
            flash("Invalid credentials.", "danger")
            return render_template("login.html")
        if not user["is_verified"]:
            if api:
                return jsonify(error="Invalid credentials"), 401
            return redirect(url_for("verify", email=user["email"]))
        destination = safe_redirect_url(data.get("redirect_url") or request.args.get("next"))
        # [SECURITY-DEFENSE: MFA - Only verified local fixtures may sign in with a password alone]
        if (not production and not app.config.get("CODE_SENDER")
                and (user["id"], user["username"], user["email"]) in LAB_ACCOUNTS):
            return complete_login(conn, user["id"], user, destination, api)
        # [SECURITY-DEFENSE: MFA - Bind pending password proof to one random challenge]
        nonce = secrets.token_urlsafe(32)
        code = f"{secrets.randbelow(1000000):06d}"
        conn.execute("INSERT INTO challenges VALUES (?,?,?,?,?,0)",
                     (nonce, user["id"], user["email"], stored_code(user["email"], code), now().timestamp()+300))
    session.clear()
    session.update(pending=nonce, csrf_token=secrets.token_urlsafe(32), destination=destination)
    deliver(user["email"], code)
    if api:
        return jsonify(requires_2fa=True, csrf_token=session["csrf_token"]), 202
    return redirect(url_for("verify_2fa"))


def stored_code(email, code):
    # [SECURITY-DEFENSE: MFA - Keep only a keyed digest when delivery is configured]
    if production or app.config.get("CODE_SENDER"):
        return hmac.digest(app.secret_key.encode(), (email + ":" + code).encode(), "sha256").hex()
    return code


def deliver(email, code):
    # [SECURITY-DEFENSE: MFA - Never return a code to the requesting browser]
    sender = app.config.get("CODE_SENDER")
    if sender:
        sender(email, code)
    elif production:
        abort(503)
    # In the local lab the operator reads the code from the SQLite fixture.


@app.cli.command("lab-code")
def lab_code():
    """Read the latest local activation or sign-in code for a lab account."""
    # [SECURITY-DEFENSE: MFA - Local operator only, disabled with configured delivery]
    if production or app.config.get("CODE_SENDER"):
        raise RuntimeError("Lab delivery is disabled")
    email = input("Lab account email: ").strip().lower()
    with closing(db()) as conn, conn:
        auth_transaction(conn)
        record = conn.execute("""SELECT verification_code FROM users WHERE email=? AND is_verified=0
            AND verification_code_expires_at>? AND verification_attempts<5""", (email, now().isoformat())).fetchone()
        if not record:
            record = conn.execute("""SELECT code FROM challenges WHERE email=? AND failures<5
                                  ORDER BY expires DESC LIMIT 1""", (email,)).fetchone()
    print(record[0] if record else "No active code.")


@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    nonce = session.get("pending")
    if not nonce:
        abort(401)
    if request.method == "GET":
        return render_template("verify.html", second_factor=True)
    data = payload()
    code = data.get("code")
    with closing(db()) as conn, conn:
        auth_transaction(conn)
        # [SECURITY-DEFENSE: MFA - Consume only a live challenge for the original verified user]
        row = conn.execute("""SELECT c.*,u.username,u.role FROM challenges c JOIN users u
            ON u.id=c.uid AND u.email=c.email WHERE nonce=? AND u.is_verified=1""", (nonce,)).fetchone()
        if not row:
            return jsonify(error="Expired or consumed challenge"), 401
        if (row["failures"] >= 5 or limited(conn, "otp-ip", request.remote_addr, 15)
                or limited(conn, "otp", row["uid"], 5)):
            return jsonify(error="Too many attempts"), 429
        if ("target_email" in data or data.get("email", row["email"]) != row["email"]
                or not isinstance(code, str) or not re.fullmatch("[0-9]{6}", code)
                or not hmac.compare_digest(stored_code(row["email"], code), row["code"])):
            conn.execute("UPDATE challenges SET failures=failures+1 WHERE nonce=?", (nonce,))
            if request.is_json:
                return jsonify(error="Invalid code"), 401
            flash("Invalid code.", "danger")
            return render_template("verify.html", second_factor=True), 401
        conn.execute("DELETE FROM challenges WHERE nonce=?", (nonce,))
        return complete_login(conn, row["uid"], row, session.get("destination", "/"), request.is_json)


def complete_login(conn, uid, row, destination, api):
    conn.execute("DELETE FROM attempts WHERE (kind='login' AND subject=?) OR (kind='otp' AND subject=?)",
                 (row["username"], uid))
    conn.execute("UPDATE users SET failed_attempts=0,locked_until=NULL,last_login_ip=? WHERE id=?",
                 (request.remote_addr, uid))
    conn.commit()
    # [SECURITY-DEFENSE: Session fixation - Rotate session state after successful authentication]
    session.clear()
    session.update(user_id=uid, csrf_token=secrets.token_urlsafe(32))
    audit("login", uid)
    if api:
        return jsonify(success=True, user_id=uid, user=row["username"], role=row["role"], csrf_token=session["csrf_token"])
    flash(f"Welcome back, {row['username']}!", "success")
    return redirect(safe_redirect_url(destination))


def product_results(query, minimum, maximum, sort):
    if sort not in {"name", "price", "stock", "id", "description"}:
        return jsonify(error="Invalid sort key"), 400
    pattern = f"%{query}%"
    with closing(db()) as conn:
        rows = conn.execute("""
            SELECT * FROM products
            WHERE (name LIKE ? OR description LIKE ?) AND price BETWEEN ? AND ?
            ORDER BY CASE ? WHEN 'name' THEN name WHEN 'price' THEN price
                WHEN 'stock' THEN stock WHEN 'description' THEN description
                WHEN 'id' THEN id END, id
        """, (pattern, pattern, minimum, maximum, sort)).fetchall()
    return jsonify([dict(row) for row in rows])


@app.route("/api/products/search")
def api_product_search():
    return product_results(request.args.get("q", ""), 0, math.inf, request.args.get("sort", "name"))


@app.route("/api/admin/users/search")
@admin_required
def api_admin_user_search():
    # [SECURITY-DEFENSE: SQL Injection - Bind both search patterns]
    pattern = "%" + request.args.get("q", "") + "%"
    with closing(db()) as conn:
        rows = conn.execute("""
            SELECT id, username, email, role, is_verified, store_credit FROM users
            WHERE username LIKE ? OR email LIKE ?
        """, (pattern, pattern)).fetchall()
    return jsonify([dict(row) for row in rows])


@app.route("/api/products/filter")
def api_product_filter():
    # [SECURITY-DEFENSE: SQL Injection - Parse finite bounds before binding]
    try:
        low = float(request.args.get("min_price", "0"))
        high = float(request.args.get("max_price", "999999"))
        if not math.isfinite(low) or not math.isfinite(high) or low > high:
            raise ValueError
    except ValueError:
        return jsonify(error="Invalid price range"), 400
    return product_results("", low, high, request.args.get("order_by", "name"))


@app.route("/api/search/preview")
def api_search_preview():
    # [SECURITY-DEFENSE: XSS - Escape text and encode the link with url_for]
    return render_template_string("""
        {% extends 'base.html' %}
        {% block content %}
        <h2>Search Results for: {{ q }}</h2>
        <p>No results found for your query.</p>
        <a href="{{ url_for('products', q=q) }}">Try the full catalogue</a>
        {% endblock %}
    """, q=request.args.get("q", ""))


@app.route("/api/profile/update", methods=["POST"])
def api_profile_update():
    # [SECURITY-DEFENSE: Access Control - Resolve the authenticated profile]
    user = current_user()
    if not user:
        return jsonify(error="Not authenticated"), 401
    data = payload()
    try:
        changed = save_profile(user, validate_username(data.get("username")), validate_email(data.get("email")))
    except (ValueError, sqlite3.IntegrityError):
        return jsonify(error="Invalid or unavailable profile"), 400
    return jsonify(success=True, verification_required=changed)


def save_profile(user, username, email):
    # [SECURITY-DEFENSE: Profile - Allowlist fields and reverify a new coupon and MFA address]
    changed = email != user["email"]
    with closing(db()) as conn, conn:
        if changed:
            code = secrets.token_urlsafe(18)
            conn.execute("""UPDATE users SET username=?, email=?, is_verified=0, verification_code=?,
                         verification_attempts=0, verification_code_expires_at=? WHERE id=?""",
                         (username, email, stored_code(email, code), (now()+timedelta(minutes=30)).isoformat(), user["id"]))
        else:
            conn.execute("UPDATE users SET username=? WHERE id=?", (username, user["id"]))
    if changed:
        session.clear()
        deliver(email, code)
    return changed


@app.route("/api/cart/add", methods=["POST"])
@app.route("/api/cart/update", methods=["POST"])
@app.route("/api/cart/set-quantity", methods=["POST"])
def api_cart_add():
    try:
        cart = change_cart(payload(), request.path.rsplit("/", 1)[1])
    except ValueError:
        return jsonify(error="Invalid product or quantity"), 400
    result = dict(success=True, cart=cart)
    if request.path.endswith("set-quantity"):
        pid = str(payload()["product_id"])
        result.update(product_id=pid, quantity=cart[pid])
    return jsonify(result)


def owner_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user:
            return jsonify(error="Not authenticated"), 401
        return view(*args, owner_id=user["id"], **kwargs)
    return wrapped


@app.route("/api/orders/<int:order_id>")
@owner_required
def api_order_detail(order_id, owner_id):
    with closing(db()) as conn:
        order = conn.execute("SELECT orders.*,users.username,users.email FROM orders JOIN users ON users.id=orders.user_id WHERE orders.id=? AND orders.user_id=?", (order_id, owner_id)).fetchone()
        if not order:
            return jsonify({"error": "Order not found"}), 404
        items = conn.execute("SELECT oi.*,p.name FROM order_items oi JOIN products p ON p.id=oi.product_id WHERE oi.order_id=?", (order_id,)).fetchall()
    return jsonify({
        "order": dict(order),
        "items": [dict(i) for i in items]
    })


@app.route("/api/users/<int:user_id>/profile")
@owner_required
def api_user_profile(user_id, owner_id):
    if user_id != owner_id:
        return jsonify(error="User not found"), 404
    with closing(db()) as conn:
        user = conn.execute("SELECT id, username, email, role, is_verified, store_credit FROM users WHERE id=?", (owner_id,)).fetchone()
    if not user:
        return jsonify({"error": "User not found"}), 404

    return jsonify(dict(user))


@app.route("/api/orders/<int:order_id>/cancel", methods=["POST"])
@owner_required
def api_order_cancel(order_id, owner_id):
    # [SECURITY-DEFENSE: IDOR - Scope both lookup and cancellation to the owner]
    with closing(db()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        order = conn.execute("SELECT * FROM orders WHERE id=? AND user_id=?", (order_id, owner_id)).fetchone()
        if not order:
            return jsonify(error="Order not found"), 404
        if order["status"] != "paid":
            return jsonify(error="Order is not paid"), 409
        conn.execute("UPDATE orders SET status='cancelled' WHERE id=? AND user_id=?", (order_id, owner_id))
        conn.execute("UPDATE users SET store_credit=round(store_credit+?,2) WHERE id=?", (order["total_amount"], order["user_id"]))
        conn.commit()
    return jsonify({"success": True, "message": "Order cancelled and credit refunded"})


@app.route("/api/admin/users")
@admin_required
def api_admin_users():
    with closing(db()) as conn:
        users = conn.execute("SELECT id, username, email, role, is_verified, store_credit FROM users ORDER BY id").fetchall()
    return jsonify([dict(u) for u in users])


@app.route("/api/admin/orders")
@admin_required
def api_admin_orders():
    with closing(db()) as conn:
        orders = conn.execute("SELECT orders.*,users.username FROM orders JOIN users ON users.id=orders.user_id ORDER BY orders.id DESC").fetchall()
    return jsonify([dict(o) for o in orders])


@app.route("/api/admin/grant-admin", methods=["POST"])
@admin_required
def api_grant_admin():
    try:
        user_id = positive_int(payload().get("user_id"), "user", 2**63-1)
    except ValueError:
        return jsonify({"error": "user_id required"}), 400
    with closing(db()) as conn:
        conn.execute("UPDATE users SET role='admin' WHERE id=?", (int(user_id),))
        conn.commit()
    return jsonify({"success": True, "message": f"User {user_id} is now admin"})


@app.route("/redirect")
def open_redirect():
    url = request.args.get("url", "/")
    return redirect(safe_redirect_url(url))


@app.route("/api/checkout", methods=["POST"])
@owner_required
def api_checkout(owner_id):
    return process_checkout(api=True)


@app.route("/api/apply-store-credit", methods=["POST"])
@admin_required
def api_apply_store_credit():
    data = payload()
    try:
        uid = positive_int(data.get("user_id"), "user", 2**63-1)
        amount = money(data.get("amount"))
    except ValueError:
        abort(400)
    # [SECURITY-DEFENSE: Credit - Restrict grants to admins and cap the resulting balance]
    with closing(db()) as conn, conn:
        if amount <= 0 or not conn.execute("""UPDATE users SET store_credit=round(store_credit+?,2)
                WHERE id=? AND store_credit BETWEEN 0 AND 1000000-?""", (amount, uid, amount)).rowcount:
            abort(400)
    return jsonify(success=True, added=amount)


@app.route("/api/apply-coupon", methods=["POST"])
@owner_required
def api_apply_coupon(owner_id):
    code = payload().get("code")
    with closing(db()) as conn:
        items = cart_items(conn)
        subtotal = round(sum(p["price"] * q for p, q in items), 2)
        # [SECURITY-DEFENSE: Coupon - Share checkout eligibility and omit private metadata]
        coupon, _ = eligible_coupon(conn, code if isinstance(code, str) else "", current_user(), subtotal)
        if not coupon or not items:
            return jsonify(error="Coupon unavailable"), 400
        return jsonify(valid=True, code=coupon["code"], discount_percent=coupon["discount_percent"])


@app.route("/api/order/confirm", methods=["POST"])
@owner_required
def api_order_confirm(owner_id):
    # [SECURITY-DEFENSE: Workflow - Confirm an existing paid purchase only]
    try:
        oid = positive_int(payload().get("order_id"), "order", 2**63-1)
    except ValueError:
        abort(400)
    with closing(db()) as conn:
        order = conn.execute("""SELECT total_amount FROM orders WHERE id=? AND user_id=?
            AND status='paid' AND EXISTS (SELECT 1 FROM order_items WHERE order_id=?)""",
            (oid, owner_id, oid)).fetchone()
    if not order:
        abort(404)
    return jsonify(success=True, order_id=oid, total=order["total_amount"])


@app.route("/api/orders/latest")
@owner_required
def api_orders_latest(owner_id):
    with closing(db()) as conn:
        orders = conn.execute("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC LIMIT 10", (owner_id,)).fetchall()
    return jsonify([dict(o) for o in orders])


@app.route("/register/complete")
def register_complete():
    return_to = request.args.get("return_to", url_for("login"))
    flash("Registration complete! Please sign in.", "success")
    return redirect(safe_redirect_url(return_to))


@app.route("/api/admin/products", methods=["GET", "POST"])
@admin_required
def api_admin_products():
    if request.method == "POST":
        try:
            with closing(db()) as conn, conn:
                conn.execute("INSERT INTO products(name,description,price,stock,image_filename) VALUES (?,?,?,?,?)",
                             product_values())
        except (ValueError, sqlite3.IntegrityError):
            abort(400)
        return jsonify({"success": True})
    with closing(db()) as conn, conn:
        products = conn.execute("SELECT * FROM products ORDER BY id DESC").fetchall()
    return jsonify([dict(p) for p in products])


@app.route("/api/admin/coupons", methods=["GET", "POST"])
@admin_required
def api_admin_coupons():
    if request.method == "POST":
        try:
            values = coupon_values()
            code = values[0]
            with closing(db()) as conn, conn:
                conn.execute("""INSERT INTO coupons(code,discount_percent,assigned_email,expires_at,max_uses,min_purchase)
                             VALUES (?,?,?,?,?,?)""", values)
        except (ValueError, sqlite3.IntegrityError):
            abort(400)
        return jsonify({"success": True, "code": code})
    with closing(db()) as conn, conn:
        coupons = conn.execute("SELECT * FROM coupons ORDER BY id DESC").fetchall()
    return jsonify([dict(c) for c in coupons])

migrate_database()
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
