# SecureShop — Attack Evidence & Retest Tracking Report

> **Target Branch:** `mainproject-test`  
> **Target Environment:** `http://127.0.0.1:5000` (Local Academic Lab Only)  
> **Purpose:** Document security controls confirmed working during Red Team testing and track `Retest Status` for all open findings awaiting Blue Team remediation.  

---

## 1. Security Controls Confirmed Working

The following attack attempts were blocked by existing defenses in [app.py](app.py):

### A-01 — SQL Injection Login Bypass Blocked (`POST /login` & `POST /login/debug`)

- **Attack Tested:** Submitted `' OR 1=1--` as the `username` with an arbitrary password.
- **Observed Result:** Rejected with `Invalid credentials.` (no authenticated session issued).
- **Defense Verified:** Parameterized SQLite queries (`?` placeholders) and independent Werkzeug password hash verification (`check_password_hash`) in `login()`.
- **Evidence:**
  ![A-01 SQLi login bypass blocked](evidence/A-01_sqli_blocked.png)

---

### M-01 / M-02 — Reused & Cross-Account Coupon Abuse Blocked (`POST /checkout`)

- **Attack Tested:** Attempted to reuse a single-use coupon (`WELCOME10`) on a second order and redeem a user-assigned coupon (`SINGLE50`, assigned to `alice@example.test`) from another account (`bob`).
- **Observed Result:** Rejected with `This coupon is not eligible for this order.` and no discount applied.
- **Defense Verified:** `checkout()` validates `is_used`, `usage_count < max_uses`, `assigned_email`, `expires_at`, and `min_purchase`, and performs atomic coupon redemption inside a `BEGIN IMMEDIATE` SQLite transaction.
- **Evidence:**
  ![M-01/M-02 Coupon abuse blocked on /checkout](evidence/M-01_coupon_blocked.png)

---

### F-01 — Unauthenticated Admin Users Access Blocked (`GET /api/admin/users`)

- **Attack Tested:** Sent an unauthenticated `GET /api/admin/users` request without a `?role=admin` query parameter.
- **Observed Result:** Blocked with HTTP `403 Forbidden` and `{"error": "Admin access required"}`.
- **Defense Verified:** Server-side `current_user()` and `user["role"] == "admin"` check rejects unauthenticated requests when no bypass query parameter is supplied *(note: `?role=admin` bypass in `api_admin_users()` still requires removal by Blue Team)*.
- **Evidence:**
  ![F-01 Unauthenticated /api/admin/users blocked](evidence/F-01_admin_users_blocked.png)

---

## 2. Retest Tracking Matrix (Open Findings)

All confirmed findings from [RED_TEAM_PENTEST_REPORT.md](RED_TEAM_PENTEST_REPORT.md) are tracked below for Blue Team remediation and Red Team retesting:

| Finding ID | Lab Ref | Endpoint(s) | Severity | Control Tested / Issue | Evidence File | Retest Status |
|---|---|---|---|---|---|---|
| **RT-01** | E-01 | `POST` / `GET /login/quick` | **Critical** | Passwordless login as `admin` | `evidence/E-01_login_quick.png` | `PENDING BLUE TEAM FIX` |
| **RT-02** | K-01, G-02, P-01 | `/api/debug/config`, `/api/debug/db`, `/api/debug/session` | **Critical** | Leaks `SECRET_KEY`, cookie flags, SQLite schema, session data | `evidence/K-01_debug_config.png`, `evidence/K-01_debug_db.png`, `evidence/G-02_P-01_debug_session.png` | `PENDING BLUE TEAM FIX` |
| **RT-03** | F-03 | `POST /api/admin/grant-admin` | **Critical** | Unauthenticated admin role escalation | `evidence/F-03_grant_admin.png` | `PENDING BLUE TEAM FIX` |
| **RT-04** | F-01 | `GET /api/admin/orders` | **High** | Unauthenticated exposure of all customer orders | `evidence/F-01_admin_orders.png` | `PENDING BLUE TEAM FIX` |
| **RT-05** | D-01, D-02, O-02 | `/api/users/1/profile`, `/api/orders/1`, `/api/orders/latest` | **High** | IDOR exposing PII, store credit, and order history | `evidence/D-01_idor_user_profile.png`, `evidence/D-02_idor_order_1.png`, `evidence/O-02_orders_latest.png` | `PENDING BLUE TEAM FIX` |
| **RT-06** | O-01, O-03 | `POST /api/order/confirm`, `POST /api/orders/1/cancel` | **High** | Checkout bypass (`total: 0`) & unauthenticated cancel/refund | `evidence/O-01_order_confirm_zero.png`, `evidence/O-03_order_cancel_refund.png` | `PENDING BLUE TEAM FIX` |
| **RT-07** | B-01, B-02 | `GET /products?q=...`, `GET /api/search/preview?q=...` | **High** | Reflected XSS executes JavaScript | `evidence/B-01_xss_products.png`, `evidence/B-02_xss_search_preview.png` | `PENDING BLUE TEAM FIX` |
| **RT-08** | N-01, J-01 | `POST /api/cart/set-quantity`, `POST /api/apply-store-credit` | **High** | Negative quantity (`-10`) & unauthenticated store credit API | `evidence/N-01_negative_quantity.png`, `evidence/J-01_store_credit.png` | `PENDING BLUE TEAM FIX` |
| **RT-09** | F-02 | `POST /profile` | **High** | Mass assignment via `role=admin` | Evidence screenshot pending | `PENDING BLUE TEAM FIX` |
| **RT-10** | I-01 | `GET /redirect?url=https://evil.com` | **Medium** | Open redirect to external domain | `evidence/I-01_open_redirect.png` | `PENDING BLUE TEAM FIX` |
| **RT-11** | L-01 | `POST /api/checkout` | **Note** | CSRF-exempt API checkout (Order #5 created, `total: 15`) | `evidence/L-01_api_checkout.png` | `PENDING BLUE TEAM FIX` |
