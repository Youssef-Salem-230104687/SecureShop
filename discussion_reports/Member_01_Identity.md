# SecureShop | Member 1 | Identity and access

Who is signed in, and what can they change?

Follow a returning customer from a password check to a verified session. Then show why a verified customer still cannot grant privileges. End by separating browser logout from server-side revocation.

## Trace one sign-in

Open login() and verify_2fa() side by side. Point to the pending nonce, the verified account join, challenge deletion and the new session. Then show how admin_required makes a separate authorization decision.

## Explain the lab boundary

A trusted operator can retrieve a live lab code with the Flask lab-code command. Configured delivery disables that path and stores keyed digests. Real delivery and recovery still need testing. Production requires a CODE_SENDER callable and returns 503 on affected account writes without it.

## Hand over to Member 2

We have established who the caller is. Next we need to make sure that their input is treated as data, that navigation stays local and that each request is protected.

## Evidence and scope

V1 covered 20 entries (A-G) with 12 passing tests. V2 revisited them and covered 25 more (H-P). The combined suite passed 57 tests in a fresh local copy. These are guide entries, some with shared causes. The results cover local scenarios only.

Sources: [SECURITY_REPORT_V1.md](../SECURITY_REPORT_V1.md), [SECURITY_REMEDIATION_REPORT_V2.md](../SECURITY_REMEDIATION_REPORT_V2.md) and [app.py](../app.py). Find the named checks in [tests/test_security_v1.py](../tests/test_security_v1.py) and [tests/test_security_v2.py](../tests/test_security_v2.py).

Branch mainproject-test, revision b6aff16.

## Password checks and admission limits

### E-01 | Passwordless sign-in (V1)

**Risk**  Alternate sign-in paths could establish identity without equivalent credential checks. One weak route undermined the normal form.

**Fix**  login() handles /login, /login/debug, /login/quick and /api/login. It requires a nonempty password matching the Werkzeug hash and a verified account. V2 adds a pending challenge after those checks.

**Evidence**  test_e_credentials rejects missing credentials and unverified accounts. A valid password now starts verification. It does not finish sign-in.

### E-02 | Username disclosure (V1)

**Risk**  Different responses for an unknown name and a wrong password could reveal who has an account.

**Fix**  The JSON login path returns the same 401 body in both cases. An unknown name still triggers password verification against a dummy hash so the route performs similar work.

**Evidence**  test_e_credentials compares both responses. Equal bodies establish response consistency. The suite did not measure timing.

### H-01 | Unlimited login attempts (V2)

**Risk**  Separate counters on alternate endpoints would let one account receive more attempts than intended.

**Fix**  SQLite records attempts across routes and workers sharing the database. In 15 minutes the limits are five requests per username and 15 per IP. Five failed passwords also lock the account for 15 minutes.

**Evidence**  test_h_shared_login_limits mixes routes and addresses. Exhausting the name or IP budget returns 429. Successful second-factor verification clears the account login counter.

### Discussion question

**Why count both usernames and IP addresses?**

A username budget follows an account across networks. An IP budget covers many names from one source. Shared networks can also hit that limit, so deployment needs accurate client addresses.

## Activation and pending sign-in

### H-02 | Unrestricted activation checks (V2)

**Risk**  Repeated guesses against two verification routes could defeat a limit enforced by only one of them.

**Fix**  /verify and /api/verify share the account's five failed attempts and a 30-minute code lifetime. Activation also has a separate 15-request IP budget per 15 minutes.

**Evidence**  test_h_activation alternates routes and checks exhaustion. Expired or locked activation needs operator recovery in the lab. There is no password reset workflow.

### P-01 | Identity established too early (V2)

**Risk**  If the password step writes user_id immediately, protected pages can treat unfinished authentication as complete.

**Fix**  login() stores a pending identifier linked to a SQLite challenge. API and quick login return 202 and a fresh CSRF token. HTML redirects to /verify-2fa. Only successful verification creates authenticated session state.

**Evidence**  test_p_binding_and_replay and mfa_helper.py check the intermediate state. Explain 202 as a request accepted with a further step outstanding.

### P-02 | Empty second-factor code (V2)

**Risk**  A missing or blank code could let an unfinished challenge pass without proof of possession.

**Fix**  verify_2fa() requires a string of exactly six ASCII digits and compares the expected value with compare_digest. The string format preserves leading zeros. The JSON client sends code and the current X-CSRFToken.

**Evidence**  test_p_binding_and_replay rejects an empty code. A valid code on the live challenge succeeds and produces a fresh session token.

### Discussion question

**How is activation different from a login code?**

Activation verifies the account email. A login code completes one pending sign-in for an already verified account. Changing the email clears the session and requires activation again.

## Challenge ownership and session lifetime

### P-03 | Code used for the wrong account (V2)

**Risk**  Letting the caller choose the verification account could connect one person's code to another person's session.

**Fix**  The pending nonce selects a challenge joined to the original verified user by ID and email. The handler rejects a changed email or target_email. Success consumes the row and derives user_id from that row.

**Evidence**  test_p_binding_and_replay rejects an account mismatch. A copied pending cookie fails after the challenge is consumed. An already authenticated cookie has different behavior.

### P-04 | Unlimited second-factor attempts (V2)

**Risk**  A limit confined to one challenge would lose its effect whenever a new challenge was issued.

**Fix**  Login codes expire after five minutes. Each challenge has five attempts. A shared five-attempt account budget spans challenges, with a separate 15-request IP budget in 15 minutes. Success clears account OTP attempts.

**Evidence**  test_p_expiration_and_budget checks expiry and exhaustion. A missing live challenge yields 401. Reaching an attempt limit yields 429.

### G-01 | Incomplete logout (V1)

**Risk**  Removing only the user identifier could leave private cart data or an old request token in the browser session.

**Fix**  POST /logout clears the entire Flask session before writing a new confirmation message. The next session must obtain a new cross-site request forgery (CSRF) token.

**Evidence**  test_g_logout finds only flash data and rejects the old token. Previously copied authenticated cookies may work until expiry or key rotation.

### Discussion question

**What does a signed Flask cookie guarantee?**

The signature lets Flask detect modification. It does not encrypt the contents or tell the server that a different browser logged out. A consumed challenge has a separate database record that the server can invalidate.

## Administrative permissions

### G-02 | Session inspection endpoint (V1)

**Risk**  An unnecessary diagnostic route exposed session details through an ordinary HTTP response.

**Fix**  The application removed /api/debug/session. This reduces disclosure even when the caller already has a session. Signing a cookie is a separate control.

**Evidence**  test_g_logout expects 404. Distinguish this retired endpoint from /login/debug, which remains a guarded sign-in alias.

### F-01 | Administrative access without permission (V1)

**Risk**  Administrative reads and writes could expose customer information or let a customer alter products and coupons.

**Fix**  admin_required loads the account and enforces its database role across administrative users, orders, search, products and coupons. Caller-supplied role hints carry no authority.

**Evidence**  test_f_roles checks anonymous 401, regular user 403 and permitted admin reads. It also checks denied writes. Use valid CSRF tokens to isolate role enforcement.

### F-03 | Unprotected administrator grants (V1)

**Risk**  A privilege-changing endpoint could give an ordinary account lasting control of the store.

**Fix**  POST /api/admin/grant-admin validates the session CSRF token and requires an administrator before changing the target's role. The target ID identifies the recipient. The current user authorizes the grant.

**Evidence**  test_f_roles compares unauthorized callers with an authorized grant. Check the stored role after the request because status alone cannot establish whether a write occurred.

### Discussion question

**Why check a role in the database on each request?**

A role can change after login. Looking up the current account lets the application enforce its current permissions. A query parameter is only input supplied by the caller.

## Profile changes and privileged fields

### C-02 | Forged profile update (V1)

**Risk**  A browser can attach a customer's cookies to an unwanted request. Accepting that request could change account details without the user's intent.

**Fix**  csrf_protection checks the form token or X-CSRFToken against session state. The profile handler also resolves current_user() to decide which record can change.

**Evidence**  test_c_tokens checks missing and incorrect tokens return 400 and a valid form works. A correct token alone grants no admin privileges.

### F-02 | Self-promotion through profile editing (V1)

**Risk**  Treating a role as an ordinary profile field allowed a customer to request administrative authority.

**Fix**  V1 removed the role assignment. In V2 save_profile() takes the current account, validated username and email. Its explicit SQL update leaves the role outside this write path.

**Evidence**  test_f_roles submits a role alongside profile data and confirms the database role remains unchanged. The dedicated grant operation has its own permission check.

### L-03 | Overly broad profile assignment (V2)

**Risk**  The same field-selection flaw also raises a wider question. Can a customer set any protected attribute, including credit, through the form?

**Fix**  V2 shares save_profile() between HTML and API updates. Credit and role are excluded. A new email resets verification, issues a fresh activation code and clears the session because that address receives future codes.

**Evidence**  test_j_profile_email_and_coupon covers protected fields and reactivation. V1 closed role assignment while credit protection was completed in V2.

### Discussion question

**Why do F-02 and L-03 both appear?**

The guide classified one profile assignment problem under privilege escalation and client-controlled fields. Count both guide IDs for traceability and describe one shared repair.
