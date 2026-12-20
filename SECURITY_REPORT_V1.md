# SecureShop remediation report — Version 1

**Scope** covers the 20 findings in [ATTACK_GUIDE.md](ATTACK_GUIDE.md) from A-01 through G-02. The original guide remains the baseline. No database reset, schema change or dependency installation was needed in the working tree.

**Result** — 7 category regression tests and 5 existing application tests passed in a temporary copy. This is a local lab build. Later exercises still expose sensitive configuration and authentication weaknesses that can undermine these controls.

## Implementation and verification

1. Read the route and schema contracts in ARCHITECTURE.md and mapped each guide entry to its Flask handler or Jinja template.
2. Updated [app.py](app.py) and the three templates listed below. The table records each change and the checks performed with Flask's test client.
3. Added [tests/test_security_v1.py](tests/test_security_v1.py). Each test uses a fresh SQLite fixture. Authorization tests supply valid CSRF tokens so a missing token cannot mask a failed permission check.
4. Ran both test modules in isolation, reviewed the diff and ran git diff --check.

| Guide ID | Change | Verification |
| --- | --- | --- |
| A-01 | Bound the debug login username and removed the fallback query. | An apostrophe in a username produced no authenticated session. Valid credentials worked. |
| A-02 | Bound both product search patterns and selected sort keys through a static SQL CASE expression. | Ordinary search returned the expected product. Unknown sort keys returned 400. |
| A-03 | Restricted user search to admins and bound username and email patterns. | An admin could search for text containing an apostrophe. Anonymous and ordinary callers were denied. |
| A-04 | Parsed finite price bounds, checked their order and bound both values. Reused the sort allowlist. | Invalid bounds and sort keys returned 400. Valid price filtering returned three correctly ordered rows. |
| B-01 | Restored Jinja escaping in templates/products.html. | Markup appeared as escaped text. |
| B-02 | Passed preview text as template data and built the catalogue link with url_for. | Preview output escaped the markup marker. |
| B-03 | Removed the safe filter in templates/product.html. | A stored review rendered as text. |
| B-04 | Removed the safe filter in templates/admin_users.html. | A stored username rendered as text. |
| C-01 | Replaced the broad API exemption with named exceptions for later exercises. Protected cart add, update and set-quantity. | Missing and wrong tokens returned 400. A valid header allowed a cart addition. |
| C-02 | Required the session token and resolved the current account before profile updates. | Invalid tokens returned 400. A valid form submission succeeded. |
| D-01 | Limited profile reads to the authenticated account. | Anonymous, other-account and owner requests returned 401, 404 and 200 respectively. |
| D-02 | Scoped order lookup to the owner before loading line items. | The same three access checks passed. |
| D-03 | Checked ownership inside the cancellation transaction and rejected a second cancellation. | Denied requests left credit unchanged. The owner received one refund and a repeat returned 409. |
| E-01 | Required a password hash match and verified account on quick, debug and JSON login. | Passwordless quick login and unverified JSON login failed. Valid logins rotated the token. |
| E-02 | Used one JSON credential failure response and performed a dummy hash check for unknown users. | Unknown user and incorrect password returned identical 401 bodies. Timing was not benchmarked. |
| F-01 | Applied the database-backed admin guard to users, orders, products, coupons and user search. Ignored query roles. | Anonymous and ordinary callers received 401 and 403. Admin reads succeeded. Unauthorized product and coupon writes failed. |
| F-02 | Removed role assignment from the profile form handler. | A submitted admin role left the database role unchanged. |
| F-03 | Required an administrator and CSRF token for role grants. | Only an authenticated administrator with a valid token changed the role. |
| G-01 | Cleared the whole session on logout before adding a fresh confirmation message. | Only flash state remained. The old CSRF token failed. |
| G-02 | Removed the session inspection route. | GET /api/debug/session returned 404. |

## Compatibility and limits

- For protected POSTs, fetch /login with the same cookie jar and send the hidden csrf_token as a form field or X-CSRFToken header. Fetch a fresh token after authentication. This affects later examples that reuse login or cart routes. The rate limits, redirect logic, pricing and quantity rules of those exercises were left alone.
- F-02 and L-03 describe the same role assignment. Closing F-02 also blocks L-03. Profile credit handling remains unchanged. No separate H–P fixes were attempted.
- Sort keys are name, price, stock, id and description in ascending order. Personal API reads and cancellation are owner-only, including for administrators. Admin order listing remains available separately.
- Logout clears the current browser session. It does not revoke previously copied signed cookies server-side. Category K configuration exposure and the later 2FA exercise remain outside scope. Keep this build isolated.
- Python 3.14 emitted SQLite ResourceWarning messages during the run. The revised query handlers explicitly close connections. Other existing database helpers still use transaction contexts without explicit closure. No test failed. The full lab demonstration suite was outside this run.

## Reproduce in PowerShell

Run from the repository root. The temporary copy isolates startup migrations and fixture initialization from the working database.

```powershell
$python = (Resolve-Path .venv\Scripts\python.exe).Path
$tmp = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
Copy-Item app.py,init_db.py,security_middleware.py,templates,tests/test_app.py,tests/test_security_v1.py -Destination $tmp.FullName -Recurse
Push-Location $tmp.FullName
try {
    & $python init_db.py
    & $python -m unittest -v test_security_v1 test_app
} finally {
    Pop-Location
}
git diff --check
```

The run completed with **12 tests passed** and no whitespace errors. The temporary directory contains only test copies and disposable data.

Implementation references include [Flask security considerations](https://flask.palletsprojects.com/en/stable/web-security/) and [Python SQLite parameter binding](https://docs.python.org/3/library/sqlite3.html#how-to-use-placeholders-to-bind-values-in-sql-queries).
