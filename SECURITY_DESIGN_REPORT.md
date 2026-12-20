# SecureShop — Security Design & Threat Modeling Report

> **Project:** SecureShop E-Commerce Web Application  
> **Target Branch:** `mainproject-test`  
> **Environment:** Local Academic Lab (`http://127.0.0.1:5000`)  
> **References:** [VULNERABILITY_MATRIX.md](VULNERABILITY_MATRIX.md), [ATTACK_GUIDE.md](ATTACK_GUIDE.md), [SECURITY_COVERAGE.md](SECURITY_COVERAGE.md), [RED_TEAM_PENTEST_REPORT.md](RED_TEAM_PENTEST_REPORT.md), [ATTACK_EVIDENCE_REPORT.md](ATTACK_EVIDENCE_REPORT.md)  

---

## 1. Executive Summary & Architectural Posture

SecureShop is a Python/Flask and SQLite e-commerce application designed for software security education. Its `mainproject-test` branch operates as a **hybrid build**:
- The **hardened storefront routes** (`/`, `/products`, `/login`, `/register`, `/verify`, `/cart/*`, `/checkout`, `/orders/*`, `/newsletter`, `/admin/*`, `/download`, `/files`) implement parameterized SQL queries, Werkzeug password hashing, CSRF token verification, `@login_required` / `@admin_required` decorators, atomic `BEGIN IMMEDIATE` checkout transactions, and canonical path containment.
- Simultaneously, `app.py` and three Jinja2 templates (`products.html`, `product.html`, `admin_users.html`) expose **intentionally vulnerable lab surfaces** (`/api/*`, `/login/quick`, `/login/debug`, `/verify-2fa`, `/redirect`, `POST /profile` mass assignment, `DEBUG=True`, hardcoded `SECRET_KEY`, and `|safe` template rendering) spanning **60 documented vulnerabilities across Categories A–P**.

This document defines the complete **Threat Model** (assets, stakeholders, entry points, trust boundaries, attacker profiles, and STRIDE analysis) and the **Full Security Coverage Matrix** mapping OWASP Top 10 (2021) and Course Labs 1–3 (Categories A–P, with deep focus on Labs 2.1–3.1 Categories L–P) to their root causes, implemented defenses, and required Blue Team remediations.

---

## 2. System Architecture & Trust Boundaries

### 2.1 Technology Stack & Components

| Layer | Component | Purpose | Security Relevance |
|---|---|---|---|
| **Presentation** | Jinja2 + Bootstrap 5 (`templates/*.html`, `static/style.css`) | Storefront, checkout, profile, and admin UI | Auto-escaping prevents XSS unless bypassed with `\|safe` |
| **Application** | Flask (`app.py`, `security_middleware.py`) | Routing, session cookies, CSRF, auth, business logic | Enforces decorators, CSRF, rate limits, and transactions |
| **Data Store** | SQLite (`secureshop.db`, initialized by `init_db.py`) | Persists `users`, `products`, `coupons`, `orders`, `order_items`, `reviews`, `audit_events`, `newsletter_subscribers` | Requires `?` parameterization, `CHECK` constraints, and `BEGIN IMMEDIATE` locking |
| **Filesystem** | `test_files/`, `demo_files/`, `evidence/` | Downloadable files & pentest evidence | Requires canonical path containment (`safe_file()`) |

### 2.2 Trust Boundaries

1. **Browser / HTTP Client ↔ Flask Application (`127.0.0.1:5000`):**
   - All HTTP parameters, JSON bodies, form fields, query strings, headers, and cookies crossing this boundary are **untrusted**.
   - Client-signed Flask session cookies rely entirely on `SECRET_KEY` confidentiality (`hmac` integrity). Exposing `SECRET_KEY` via `/api/debug/config` collapses this boundary completely.
2. **Unauthenticated Routes ↔ Authenticated User Session:**
   - Enforced by `@login_required` and `session["user_id"]`.
   - Bypassed by `/login/quick`, `/verify-2fa` (premature session assignment), and unauthenticated `/api/*` endpoints.
3. **Standard Customer (`role='user'`) ↔ Administrator (`role='admin'`):**
   - Enforced by `@admin_required` checking server-side `users.role`.
   - Bypassed by `/api/admin/grant-admin`, `/api/admin/orders`, `/api/admin/users?role=admin`, and `POST /profile` (`role=admin` mass assignment).
4. **Flask Application ↔ SQLite (`secureshop.db`) & Filesystem:**
   - SQLite must only receive parameterized queries (`?`) and atomic transactions (`BEGIN IMMEDIATE`).
   - File downloads must resolve strictly inside `UPLOAD_DIR` / `DEMO_DIR`.

---

## 3. Threat Model

### 3.1 Protected Assets

| Asset ID | Asset | Description | Confidentiality | Integrity | Availability |
|---|---|---|---|---|---|
| **AS-01** | **User Credentials & Accounts** | `password_hash`, `is_verified`, `verification_code`, `role` in `users` | High | **Critical** | High |
| **AS-02** | **Session Tokens & `SECRET_KEY`** | Flask `SECRET_KEY` and signed `session` cookies (`user_id`, `csrf_token`) | **Critical** | **Critical** | Medium |
| **AS-03** | **Store Credit & Financial State** | `users.store_credit`, `orders.total_amount`, `coupons` redemption state | Medium | **Critical** | Medium |
| **AS-04** | **Customer PII & Order History** | Usernames, emails, order line items, `audit_events`, `newsletter_subscribers` | **High** | High | Medium |
| **AS-05** | **Product Catalogue & Inventory** | `products.price`, `products.stock`, product descriptions & reviews | Low | **High** | High |
| **AS-06** | **Application Config & Schema** | `app.config`, `sqlite_master` DDL, server paths | **High** | High | Medium |

### 3.2 Stakeholders

- **Customers (`alice`, `bob`, newly registered users):** Expect private order history, accurate store-credit balances, fair coupon rules, and protection against account takeover or XSS.
- **Administrators (`admin`):** Manage users, products, and coupons; require strict role isolation and protection against privilege escalation.
- **Red Team (Penetration Testers):** Assesses `mainproject-test` using Burp Suite and browser checks to identify exploitable gaps and verify working defenses.
- **Blue Team (Developers):** Remediates confirmed findings in `app.py` and `templates/` and maintains automated regression tests (`pytest`).
- **Course Evaluators:** Audit traceability between Threat Model, Pentest Findings, Evidence, and Remediation.

### 3.3 Entry Points & Attack Surface

| Entry Point Group | Routes | Auth Required | CSRF Enforced | Risk Profile |
|---|---|---|---|---|
| **Authentication & Verification** | `/register`, `/verify`, `/login`, `/logout`, `/login/quick`, `/login/debug`, `/api/login`, `/api/verify`, `/verify-2fa` | Public | Partial (`CSRF_EXEMPT_PATHS` bypasses `/api/`, `/login/debug`, `/login/quick`, `/verify-2fa`) | **Critical** — passwordless login, 2FA bypass, no API rate limit |
| **Profile & Account** | `/profile`, `/api/profile/update`, `/api/users/<id>/profile` | `/profile`: Yes; `/api/*`: **No** | `/profile`: Yes; `/api/*`: **No** | **High** — mass assignment (`role`, `store_credit`), IDOR |
| **Catalogue & Search** | `/`, `/products`, `/product/<id>`, `/api/products/search`, `/api/products/filter`, `/api/search/preview` | Public | N/A (`GET`) | **High** — reflected/stored XSS (`\|safe`), SQLi in `/api/products/*` |
| **Cart & Checkout** | `/cart/*`, `/checkout`, `/api/cart/*`, `/api/checkout`, `/api/apply-coupon`, `/api/apply-store-credit`, `/api/order/confirm` | Storefront: Yes; `/api/*`: **No** | Storefront: Yes; `/api/*`: **No** | **Critical** — workflow bypass, negative quantities, client-trusted totals |
| **Orders** | `/orders`, `/orders/<id>`, `/api/orders/<id>`, `/api/orders/<id>/cancel`, `/api/orders/latest` | Storefront: Yes; `/api/*`: **No** | `/api/*`: **No** | **High** — IDOR, unauthenticated cancel/double refund |
| **Administration** | `/admin`, `/admin/users`, `/admin/products`, `/admin/coupons`, `/api/admin/*` | Storefront: Admin; `/api/admin/*`: **No/Bypassable** | `/api/admin/*`: **No** | **Critical** — `/api/admin/grant-admin`, `/api/admin/orders`, `?role=admin` |
| **Debug & Redirects** | `/api/debug/config`, `/api/debug/db`, `/api/debug/env`, `/api/debug/session`, `/redirect`, `/register/complete` | **None** | **No** | **Critical** — leaks `SECRET_KEY`, schema, session; open redirect |
| **File Downloads** | `/download`, `/files` | Public | N/A (`GET`) | **Low/Med** — protected by `safe_file()` canonical containment |

### 3.4 Attacker Profiles

| Profile | Capabilities | Primary Objectives |
|---|---|---|
| **T1 — Unauthenticated External Attacker** | Network access to `127.0.0.1:5000`, curl/Burp Repeater/Intruder | Passwordless admin login (`/login/quick`), unauthenticated `/api/admin/grant-admin`, leaking `SECRET_KEY` via `/api/debug/config`, IDOR data harvesting |
| **T2 — Malicious Authenticated Customer** | Valid customer account (`alice` or `bob`) + session cookie | Mass assignment (`role=admin` on `/profile`), cancelling other users' orders for refunds, negative cart quantities, coupon abuse |
| **T3 — Cross-Site / Phishing Attacker** | Controls external origin (`evil.com`) and tricks victim into clicking links or submitting forms | Reflected/Stored XSS (`B-01`, `B-02`, `B-03`), CSRF against `/api/*` endpoints, Open Redirect (`/redirect?url=https://evil.com`) |
| **T4 — Automated Brute-Force / Race Attacker** | Burp Intruder, multi-threaded scripts | Credential stuffing on `/api/login`, 2FA code brute-force on `/verify-2fa` & `/api/verify`, parallel coupon redemption |

### 3.5 STRIDE Threat Analysis

| STRIDE Category | Concrete Threats in SecureShop | Primary Affected Assets |
|---|---|---|
| **Spoofing** | Passwordless `/login/quick` (`E-01`), session cookie forgery using leaked `SECRET_KEY` (`K-01`/`L-09`), premature session in `/verify-2fa` (`P-01`), cross-user 2FA (`P-04`) | `AS-01`, `AS-02` |
| **Tampering** | Mass assignment of `role`/`store_credit` on `/profile` (`F-04`/`L-05`), negative cart quantities (`N-01`), client-supplied checkout totals (`L-01`), unauthenticated `/api/admin/grant-admin` (`F-03`) | `AS-01`, `AS-03`, `AS-05` |
| **Repudiation** | Unauthenticated `/api/order/confirm` and `/api/orders/<id>/cancel` bypass `audit_events` attribution; shared/forged session cookies obscure actor identity | `AS-03`, `AS-04` |
| **Information Disclosure** | `/api/debug/config` (`SECRET_KEY`), `/api/debug/db` (schema), `/api/debug/session` (session tokens), `/api/admin/orders` (all orders), `/api/users/<id>/profile` & `/api/orders/<id>` (IDOR) | `AS-02`, `AS-04`, `AS-06` |
| **Denial of Service** | Extremely large cart quantities (`N-04`), unauthenticated order cancellation (`O-04`), missing rate limits on `/api/login` and `/api/verify` (`H-01`, `H-03`) | `AS-03`, `AS-05` |
| **Elevation of Privilege** | `/api/admin/grant-admin` (`F-03`), `POST /profile` `role=admin` (`F-02`/`F-04`), `/api/admin/users?role=admin` (`F-02`), Stored/Reflected XSS in admin/user views (`B-01`–`B-04`) | `AS-01`, `AS-02` |

---

## 4. Full Security Coverage Matrix (OWASP Top 10 & Course Labs A–P)

### 4.1 OWASP Top 10 (2021) & Lab 1 (Categories A–K)

| OWASP 2021 | Lab Cat | Vulnerability Scope | Root Cause in `mainproject-test` | Implemented Defense (Where Hardened) | Red Team Status & Required Fix |
|---|---|---|---|---|---|
| **A01: Broken Access Control** | **C, D, F, I** | IDOR (`/api/users/<id>/profile`, `/api/orders/<id>`), Admin APIs (`/api/admin/orders`, `/api/admin/grant-admin`, `?role=admin`), Mass Assignment (`POST /profile`), CSRF exemptions (`/api/*`), Open Redirect (`/redirect`) | Missing `@login_required`/`@admin_required` on `/api/*`; `CSRF_EXEMPT_PATHS` bypass; `profile()` accepts `role`/`store_credit`; `open_redirect()` skips `safe_redirect_url()` | Storefront `/orders/<id>` checks `user_id`; `/admin/*` uses `@admin_required`; `safe_redirect_url()` blocks external URLs; `csrf_protection()` uses `hmac.compare_digest` | **Open (`RT-03`, `RT-04`, `RT-05`, `RT-09`, `RT-10`, `RT-11`)** — Remove vulnerable `/api/*` & `/redirect` routes or enforce decorators + CSRF + allowlisted `profile()` fields |
| **A02: Cryptographic Failures** | **K, G** | Hardcoded weak `SECRET_KEY` (`"supersecretkey-not-random"`), `SESSION_COOKIE_SECURE=False` | Fallback string in `app.config`; `/api/debug/config` leaks `SECRET_KEY` | Passwords hashed with Werkzeug (`generate_password_hash` / `check_password_hash`); `SESSION_COOKIE_HTTPONLY=True`, `SAMESITE="Lax"` | **Open (`RT-02`)** — Remove `/api/debug/*`, require env `SECRET_KEY`, set `DEBUG=False` |
| **A03: Injection** | **A, B** | SQLi in `/login/debug`, `/api/products/search`, `/api/products/filter`, `/api/admin/users/search`; XSS (`\|safe` in `products.html`, `product.html`, `admin_users.html`, `/api/search/preview`) | f-string SQL interpolation in `/api/*` & `/login/debug`; `\|safe` disables Jinja2 auto-escaping | Hardened `/login`, `/products`, `/checkout`, `/admin` use `?` parameterized SQL (`A-01` blocked in `ATTACK_EVIDENCE_REPORT.md`) | **Open (`RT-07`)** — Remove `\|safe` from templates, sanitize/escape `/api/search/preview`, remove f-string SQL routes |
| **A04: Insecure Design** | **J, L–P** | Business logic, client trust, workflow bypass, broken 2FA | Trusting client fields and skipping checkout state machine | Hardened `/checkout` uses server DB prices & `BEGIN IMMEDIATE` transactions | **Open (`RT-06`, `RT-08`)** — See Section 4.2 (Categories L–P) |
| **A05: Security Misconfiguration** | **K** | `DEBUG=True`, `/api/debug/config`, `/api/debug/db`, `/api/debug/env`, `/api/debug/session`, missing headers/tracebacks on `/api/*` | Debug endpoints exposed unconditionally; `DEBUG=True` in `app.config` | Storefront responses include `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `CSP`, and custom error pages | **Open (`RT-02`)** — Remove `/api/debug/*`, set `DEBUG=False`, apply security headers & error handlers globally |
| **A07: Identification & Auth Failures** | **E, G, H, P** | Passwordless `/login/quick`, unverified login in `/api/login` & `/login/debug`, account enumeration, no API rate limiting, broken `/verify-2fa` | Missing password/verification checks; no IP/account lockout on `/api/login` & `/api/verify`; `session.clear()` omitted | `/login` enforces `check_password_hash`, `is_verified == 1`, 5-attempt lockout, IP throttling, and `session.clear()` | **Open (`RT-01`)** — Remove `/login/quick` & `/login/debug`; enforce rate limits & `session.clear()` on all auth paths |

---

### 4.2 Course Labs 2.1–3.1 Deep Dive (Categories L–P)

| Lab & Category | IDs | Vulnerability Description | Root Cause in `app.py` | Existing Defense (Storefront) | Red Team Finding / Required Remediation |
|---|---|---|---|---|---|
| **Lab 2.1 — Category L: Excessive Trust in Client-Side Controls** | `L-01` to `L-05` | Accepting client-submitted `total`, `price_<id>`, `discount` in `/api/checkout`; `user_id` & `amount` in `/api/apply-store-credit`; `role` & `store_credit` in `POST /profile` | Server trusts form/JSON parameters for authoritative pricing, identity, and privilege attributes | `/checkout` recalculates all line-item prices, discounts, and totals strictly from `products` and `coupons` in SQLite | **Confirmed (`RT-08`, `RT-09`, `RT-11`)** — Remove `/api/apply-store-credit` & client price/total overrides in `/api/checkout`; allowlist only `username`/`email` in `profile()` |
| **Lab 2.1 — Category M: Flawed Enforcement of Business Rules** | `M-01` to `M-05` | Coupon reuse (`is_used`/`max_uses` ignored), `min_purchase` ignored, `assigned_email` ignored, `expires_at` ignored, stock limits ignored | `/api/checkout` and `/api/apply-coupon` omit eligibility, ownership, expiry, and inventory checks | `/checkout` enforces all coupon rules and `stock >= qty` inside a `BEGIN IMMEDIATE` transaction (`M-01`/`M-02` blocked in `ATTACK_EVIDENCE_REPORT.md`) | **Verified on `/checkout`; Open on `/api/*`** — Route all checkouts through hardened `checkout()` and remove `/api/apply-coupon` data leaks |
| **Lab 2.2 — Category N: Inconsistent Handling of Exceptional Input** | `N-01` to `N-06` | `/api/cart/set-quantity` accepts `-10`, `0`, `2.5`, `999999999`, or silently defaults missing params to `1`; `/api/cart/update` accepts negative quantities | `float(quantity)` parsing without positive-integer or upper-bound validation; `except` block silently sets `1` | `/cart/add` and `/cart/update` use `positive_int()` helper rejecting `<= 0` and non-integers | **Confirmed (`RT-08`: `N-01`)** — Enforce `positive_int()` + `<= stock` across all cart endpoints; return HTTP `400` on invalid/missing/NaN/Infinity inputs |
| **Lab 2.3 — Category O: Insufficient Workflow Validation** | `O-01` to `O-04` | `/api/order/confirm` creates paid orders (`total: 0`) without cart/checkout; `/api/orders/latest` exposes recent orders unauthenticated; `/api/orders/<id>/cancel` cancels & refunds any order repeatedly | State machine bypassed (`confirm` skips cart/payment; `cancel` lacks ownership and `status == 'paid'` guard) | `/checkout` requires non-empty cart, valid credit, and atomic order creation; `/orders/<id>` checks ownership | **Confirmed (`RT-05`, `RT-06`)** — Remove `/api/order/confirm` & `/api/orders/latest`; require auth, ownership, and atomic `status='paid'` transition on cancel |
| **Lab 3.1 — Category P: Broken 2FA Logic** | `P-01` to `P-07` | `/verify-2fa` sets `session["user_id"]` before checking code, accepts empty code, ignores expiry, allows `target_email` cross-user check, has no attempt limit or code invalidation; `/api/verify` lacks throttling | `verify_2fa()` assigns session prematurely and omits binding, expiry, rate-limit, and single-use invalidation | `/verify` enforces 5-attempt limit (`verification_attempts >= 5`), 30-min expiry (`verification_code_expires_at`), and clears code on success | **Confirmed (`RT-02` session exposure)** — Remove `/verify-2fa` & `/api/verify` or enforce post-verification session creation, binding, expiry, single-use invalidation, and throttling |

---

## 5. Blue Team Remediation Roadmap & Verification Plan

1. **Phase 1 — Immediate Critical Containment (P0):**
   - Remove `/login/quick`, `/login/debug`, `/api/debug/*`, and `/api/admin/grant-admin`.
   - Set `DEBUG=False` and require `SECRET_KEY` from environment variables.
2. **Phase 2 — Access Control, CSRF & Workflow Hardening (P1):**
   - Remove `/api/` and `/verify-2fa` from `CSRF_EXEMPT_PATHS`.
   - Strip `role` and `store_credit` handling from `profile()`.
   - Remove `/api/order/confirm`, `/api/orders/latest`, `/api/apply-store-credit`, and add `@login_required` + ownership + atomic `status='paid'` checks to order cancellation.
   - Add `@admin_required` to `/api/admin/orders` and remove `?role=admin` bypass in `/api/admin/users`.
3. **Phase 3 — Input, XSS & Redirect Hardening (P1/P2):**
   - Remove `|safe` from `templates/products.html`, `templates/product.html`, and `templates/admin_users.html`; escape `/api/search/preview`.
   - Enforce `positive_int()` on all cart quantity endpoints.
   - Apply `safe_redirect_url()` to `/redirect` (or remove it).
4. **Phase 4 — Retest & Closure:**
   - Re-run `pytest -q` and retest every `PENDING BLUE TEAM FIX` item in [ATTACK_EVIDENCE_REPORT.md](ATTACK_EVIDENCE_REPORT.md) with Burp Suite, updating each row to `RETEST PASSED` once verified.
