# SecureShop security remediation V2

## 1. Executive summary

All 57 local tests passed, including 14 new H–P regression tests. The storefront and APIs now share password and second-factor checks, coupon rules, cart validation and checkout. Every sign-in requires a second step. The local lab uses a trusted operator to retrieve codes. Production delivery still needs integration and verification.

This review covered the supplied guide and V1 record, Flask handlers, middleware, schema, relevant templates and tests. All execution used disposable local copies. The original guide, V1 report and working database were preserved.

## 2. Project architecture

Python and Flask serve Jinja/Bootstrap pages and JSON APIs from app.py. Werkzeug handles passwords. Flask signs client-side sessions. SQLite holds accounts, products, coupons, orders, line items, reviews, newsletter subscriptions and audit events. security_middleware.py records request context. init_db.py creates disposable lab data and resets its target when run.

V2 creates two additional SQLite tables on first authentication use. Indexed attempts stores rolling limits across workers sharing the database. Challenges stores a random pending identifier, account, address, code or digest, expiry and failure count. Both tables are pruned during authentication transactions. Existing databases need write access. No new dependency is required.

## 3. Previous fixes verification

Each row was checked against the current implementation and the corresponding test in tests/test_security_v1.py. Tests for protected actions use a valid CSRF token when checking authorization.

| Guide | Status | Implementation and evidence |
| --- | --- | --- |
| A-01 | FIXED | Shared login binds username and checks the password. An apostrophe did not establish identity. |
| A-02 | FIXED | product_results binds both patterns and uses static CASE ordering. Search and invalid sort tests passed. |
| A-03 | FIXED | api_admin_user_search binds patterns behind admin_required. Admin and denied callers were checked. |
| A-04 | FIXED | api_product_filter checks finite ordered bounds and delegates sorting. Invalid and ordered cases passed. |
| B-01 | FIXED | products.html escapes query text. |
| B-02 | FIXED | api_search_preview passes template data and builds its URL with url_for. |
| B-03 | FIXED | product.html escapes stored review text. |
| B-04 | FIXED | admin_users.html escapes stored names. All four B responses rendered the escaped marker. |
| C-01 | FIXED | csrf_protection rejects missing and incorrect cart tokens. A valid header allowed addition. |
| C-02 | FIXED | Profile updates require CSRF and current_user. A valid form succeeded. |
| D-01 | FIXED | api_user_profile compares the requested account with the owner. |
| D-02 | FIXED | api_order_detail scopes the order before reading items. D-01 and D-02 returned 401, 404 and 200 for anonymous, other and owner access. |
| D-03 | FIXED | api_order_cancel serializes owner lookup and refund. Denials preserved credit and a repeat returned 409. V2 also requires paid status. |
| E-01 | FIXED | All login variants reject missing or invalid credentials and unverified accounts. Valid credentials now require MFA before session creation. |
| E-02 | FIXED | Unknown and incorrect API credentials returned identical 401 responses. A dummy hash remains in use. Timing was not benchmarked. |
| F-01 | FIXED | Database role checks cover admin reads, search and writes. Anonymous and regular users were denied. |
| F-02 | FIXED | save_profile writes allowlisted fields. Submitted role and credit did not change. |
| F-03 | FIXED | api_grant_admin requires CSRF and an administrator. Only the authorized grant changed the role. |
| G-01 | FIXED | logout clears browser session state. Only flash data remained and the previous token failed. Copied authenticated cookies remain a separate limitation. |
| G-02 | FIXED | The session inspection URL returned 404. |

## 4. Category H–P assessment

FIXED refers to the guide behavior verified in local tests. Deployment checks are listed separately.

| Guide | Status | Regression evidence |
| --- | --- | --- |
| H-01, H-02 | FIXED | Mixed login routes hit a shared limit across IPs. A populated IP budget blocked another account. Mixed activation routes exhausted the same five attempts. |
| Password reset | NOT APPLICABLE | No reset route or reset workflow exists. |
| I-01–I-03 | FIXED | Redirect and registration completion reject external and ambiguous paths. Both form logins validated the final destination through MFA. Local cart navigation succeeded. |
| J-01 | FIXED | Only an admin could grant bounded credit. Invalid amounts and profile overrides left balances unchanged. |
| J-02 | FIXED | Assigned, unknown and below-minimum coupons returned equivalent preview errors. Eligible previews omitted assignment and usage details. |
| J-03, N-01–N-03 | FIXED | Invalid updates were atomic. Tests covered missing set quantity, fractional, negative, zero, excessive, boolean, structured and malformed inputs, valid stock limits and bulk updates. |
| K-01, K-02 | FIXED | Debug URLs returned 404. A forced API exception returned a generic 500. API success and error responses carried protective headers and omitted cross-origin grants. |
| L-01–L-03 | FIXED | A $15 item with a 10% coupon cost $13.50 despite client overrides. Stored unit price, stock, credit, owner and protected profile fields were verified. |
| M-01, M-02 | FIXED | Repeat redemption, wrong owner and insufficient subtotal failed. Two concurrent storefront requests produced one discounted order. |
| O-01–O-03 | FIXED | Direct creation failed. Confirmation required an existing paid purchase. Latest orders were owner-only. Pending, foreign and repeated refunds failed. |
| P-01–P-04 | FIXED | Pending, empty, wrong-account, expired, consumed and exhausted challenges could not authenticate. Valid completion rotated session state. A copied pending cookie failed after consumption. |
| Production delivery and hosting | NEEDS MANUAL VERIFICATION | Only a test callback and local operator delivery were exercised. |

## 5. Confirmed security issues

The alternate login and activation routes omitted limits. The second-factor route could establish identity before verification. Multiple redirects accepted unchecked destinations. API checkout accepted prices and discounts, and separate endpoints could issue credit, reveal coupons, mutate quantities or create orders outside checkout. Latest orders lacked owner scoping. The original refund guard excluded only cancelled orders. Debug routes, exception details, API header exclusions and a predictable signing key weakened the other controls.

## 6. Root cause analysis

Separate HTML and API implementations applied different trust rules. The signed cookie was being used as proof of completed authentication too early. Several handlers accepted client assertions about account identity, value and workflow state. The existing transactional storefront checkout provided the basis for a shared implementation. V1 covered owner checks and browser logout but left later CSRF exceptions, profile credit, configuration and MFA unresolved.

## 7. Implemented remediations and client changes

- Login admission allows 15 requests per IP and five per username in 15 minutes. Five failed passwords also lock the account for 15 minutes. Activation codes last 30 minutes with five failed attempts. Sign-in codes last five minutes with five attempts per challenge and a shared five-attempt account budget across challenges. Activation and sign-in verification have separate 15-request IP budgets. Successful MFA clears account login and OTP counters.
- Fetch /login and supply its CSRF token on every mutation. /api/login and /login/quick return HTTP 202 after password verification. Retain cookies and send the returned token in X-CSRFToken with a JSON string field named code to /verify-2fa. Use the fresh token after completion. HTML login redirects to the verification form. Only local root-relative destinations are accepted.
- For local lab activation or login, run `.venv\Scripts\python.exe -m flask --app app lab-code` in a second terminal and enter the account email. The operator must have trusted local database access. The command returns the latest live code. Configured delivery disables this command and stores keyed digests. Changing the profile email clears the session and requires fresh activation. Newsletter codes are shown only to the matching signed-in account.
- Shared cart validation checks canonical integers, stock, cumulative quantities and update batches. Add defaults to one. Set requires quantity. HTML update retains zero for removal. Cart size is capped at 100 distinct items and quantity at 999 per item.
- Checkout obtains a SQLite write reservation before checking account, stock, price, coupon eligibility and credit. Order, line items, stock, redemption, debit and audit commit together. Confirmation accepts order_id and reads an owned paid order with items. Admin credit grants require user_id and a positive bounded amount.
- All mutations require CSRF. API and HTML responses receive headers and no-store caching. Debug mode defaults off. No cross-origin access is granted. Local startup generates an ephemeral signing key unless explicitly configured.

## 8. Modified files

| File | Change |
| --- | --- |
| app.py | Shared server controls, challenge storage and delivery, transactions, configuration and error handling |
| templates/verify.html | Separate activation and second-factor form states |
| tests/mfa_helper.py | Complete a real fixture challenge and assert the password step is unauthenticated |
| tests/test_app.py, tests/test_race.py, tests/test_security.py, tests/test_security_v1.py | Complete MFA in existing sign-in flows and remove obsolete in-memory limiter setup |
| tests/test_security_v2.py | Fourteen new regression tests |
| SECURITY_REMEDIATION_REPORT_V2.md | Verification record and deployment notes |

## 9. Regression testing results

The focused authentication and race run passed 9 tests. The existing suite passed 43 tests. The first 11-test V2 run had 10 Windows cleanup failures because SQLite fixture handles remained open. Releasing fixture references before temporary directory cleanup resolved them. All 11 passed on rerun. Three more tests covered email reactivation, malformed admin input and API error redaction. The final combined run passed **57 tests in 33.61 seconds**. A separate local process checked production key rejection, cookie attributes, HSTS, debug defaults and HTTP 503 without a sender. A local CLI code completed a real test-client login. git diff --check passed.

Reproduce in PowerShell from the repository root with the existing virtual environment and pytest. The copy isolates startup migrations and database initialization.

```powershell
$python = (Resolve-Path .venv\Scripts\python.exe).Path
$dir = New-Item -ItemType Directory -Path (Join-Path .pytest_cache ([guid]::NewGuid().ToString())) -Force
Copy-Item app.py,init_db.py,security_middleware.py,templates,static,tests,pytest.ini,demo_files,test_files -Destination $dir.FullName -Recurse
Push-Location $dir.FullName
try {
    & $python init_db.py
    & $python -m pytest -q --tb=short
} finally {
    Pop-Location
}
git diff --check
```

## 10. Remaining risks

The lab includes published demo credentials and a tracked database. Local codes are readable by database operators. Copied authenticated cookies can remain usable until expiry or key rotation. SQLite serializes writers, including password verification, and shared network addresses may encounter the IP limit. Currency still uses SQLite REAL with application rounding. Existing historical orders, balances and coupon counts were not reconciled. The test suite did not measure load, timing differences, delivery outages or browser behavior behind a proxy. Activation lockout and expired activation codes require operator recovery.

## 11. Manual verification requirements

1. Provision clean accounts and data. Reconcile legacy transactions before permitting refunds. Rotate any previously exposed signing key and discard old sessions.
2. Set FLASK_ENV to production and provide a random shared SECRET_KEY of at least 32 characters. Disable debug overrides. Configure a trusted callable in `app.config["CODE_SENDER"]` accepting email and code before serving requests. Verify receipt, retry and recovery with a controlled mailbox. Missing delivery configuration blocks production login, registration and profile writes.
3. Check HTTPS, cookie flags, HSTS, CSP compatibility with the existing inline UI, proxy client addressing and cross-origin behavior at the deployed edge. Validate shared database permissions, contention and backup handling.
4. Exercise registration, email changes, login, checkout, cancellation and logout in a browser. Update API consumers for CSRF rotation, HTTP 202 and read-only confirmation.

## 12. Final security status

**FIXED** for the documented local H–P scenarios covered by the regression suite. **NEEDS MANUAL VERIFICATION** for production delivery, deployment configuration and historical data integrity. No external service was tested.
