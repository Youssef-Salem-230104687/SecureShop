# SecureShop

SecureShop is a Flask and SQLite e-commerce web application built for software security coursework and local penetration testing (`127.0.0.1:5000` only). It provides a Bootstrap 5 storefront with account registration and verification, a session-backed shopping cart, store-credit checkout with coupons, order history, a newsletter signup flow, and an administrator console.

> **Academic Lab Notice:** On `mainproject-test`, [app.py](app.py) is a hybrid build containing both hardened storefront routes and intentionally vulnerable lab endpoints (`/api/*`, `/login/debug`, `/login/quick`, `/verify-2fa`, `/redirect`) for Red/Blue Team exercises.

---

## Setup & Running Locally

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python init_db.py
flask --app app run --host 127.0.0.1 --port 5000
```

Open `http://127.0.0.1:5000` in a browser or configure Burp Suite to proxy `127.0.0.1:5000`.  
To reset the database to its clean seeded state at any time, run `python init_db.py`. To run the automated test suite, run `pytest -q`.

---

## Seeded Test Accounts & Coupons

### Test Accounts (`init_db.py`)

In the local lab, these three accounts sign in with just their username and password. Production and deployments with `CODE_SENDER` configured still require a one-time code. Newly registered users still need to confirm their email and enter a code at sign-in.

| Username | Email | Password | Role | Store Credit | Verified |
|---|---|---|---|---|---|
| `alice` | `alice@example.test` | `alice-demo-pass` | `user` | `$500.00` | Yes (`1`) |
| `admin` | `admin@example.test` | `admin123secure` | `admin` | `$1000.00` | Yes (`1`) |
| `bob` | `bob@example.test` | `bob123secure` | `user` | `$500.00` | Yes (`1`) |

### Test Coupons (`init_db.py`)

| Code | Discount | Assigned Email | Max Uses | Min Purchase |
|---|---|---|---|---|
| `WELCOME10` | `10%` | Anyone (`""`) | `1` | `$0.00` |
| `WELCOME20` | `20%` | Anyone (`""`) | `1` | `$100.00` |
| `SINGLE50` | `50%` | `alice@example.test` | `1` | `$0.00` |

---

## Architecture Overview (One-Page Summary)

- **Stack:** Python 3.11+, Flask, SQLite (`secureshop.db` via `sqlite3`), Werkzeug password hashing & `secure_filename`, Jinja2 + Bootstrap 5 (`templates/`, `static/style.css`), and `security_middleware.py`.
- **Database Schema (`secureshop.db`):**
  - `users`: `id`, `username`, `email`, `password_hash`, `role` (`user`|`admin`), `is_verified`, `verification_code`, `store_credit`, `failed_attempts`, `last_login_ip`, `device_id`, `verification_attempts`, `verification_code_expires_at`, `locked_until`
  - `products`: `id`, `name`, `description`, `price`, `stock`, `image_filename`
  - `coupons`: `id`, `code`, `discount_percent`, `is_used`, `usage_count`, `assigned_email`, `expires_at`, `max_uses`, `min_purchase`
  - `orders` & `order_items`: order totals, coupon tracking, status (`paid`/`cancelled`), line-item quantities and unit prices
  - `reviews`, `audit_events`, `newsletter_subscribers`: product reviews, security audit trail, and newsletter-issued coupons
- **Route Architecture:**
  - **Hardened Storefront Routes:** `/`, `/products`, `/product/<id>`, `/register`, `/verify`, `/login`, `/logout`, `/cart/*`, `/checkout`, `/orders`, `/orders/<id>`, `/newsletter`, `/admin/*`, `/download`, `/files`. These enforce CSRF tokens, parameterized SQL (`?`), `@login_required` / `@admin_required`, atomic `BEGIN IMMEDIATE` checkout transactions, and canonical path containment.
  - **Lab-Vulnerable Routes & Surfaces:** `/login/quick`, `/login/debug`, `/verify-2fa`, `/redirect`, `/api/*` (exempted in `CSRF_EXEMPT_PATHS`), `POST /profile` (accepts `role` and `store_credit`), `DEBUG=True`, hardcoded `SECRET_KEY`, and `|safe` in `templates/products.html`, `templates/product.html`, and `templates/admin_users.html`.

---

## Project Documentation

- [RED_TEAM_PENTEST_REPORT.md](RED_TEAM_PENTEST_REPORT.md) — Confirmed vulnerabilities, Burp/browser evidence, and Blue Team remediation steps
- [ATTACK_EVIDENCE_REPORT.md](ATTACK_EVIDENCE_REPORT.md) — Defenses confirmed working and retest tracking matrix
- [SECURITY_DESIGN_REPORT.md](SECURITY_DESIGN_REPORT.md) — Threat model and full OWASP / Lab A–P Security Coverage Matrix
- [VULNERABILITY_MATRIX.md](VULNERABILITY_MATRIX.md) — Full 60-item vulnerability inventory (Categories A–P)
- [ATTACK_GUIDE.md](ATTACK_GUIDE.md) — Reproduction guide for Categories A–P
- [SECURITY_COVERAGE.md](SECURITY_COVERAGE.md) — Coverage summary by category and route
