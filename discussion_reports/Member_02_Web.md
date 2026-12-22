# SecureShop | Member 2 | Web and API security

Where does user input go after a request arrives?

Follow a search term into SQLite, a template and a link. Each destination interprets text differently. Then explain how SecureShop protects cart requests, personal records, redirects and responses.

## Trace one search

Show product_results() and api_search_preview() together. Identify the bound pattern, fixed sort options, escaped heading and generated link. Explain what each operation protects and where it runs.

## Explain the evidence

A Flask test client checks response bodies, headers and redirect locations. It cannot establish how a real browser, CDN or reverse proxy will handle the deployed site. Verify cookie flags, HTTPS and inline UI compatibility there.

## Hand over to Member 3

A valid session and a valid request token let us process a request. The store must still decide whether the requested quantity, discount, order and refund are valid.

## Evidence and scope

V1 covered 20 entries (A-G) with 12 passing tests. V2 revisited them and covered 25 more (H-P). The combined suite passed 57 tests in a fresh local copy. These are guide entries, some with shared causes. The results cover local scenarios only.

Sources: [SECURITY_REPORT_V1.md](../SECURITY_REPORT_V1.md), [SECURITY_REMEDIATION_REPORT_V2.md](../SECURITY_REMEDIATION_REPORT_V2.md) and [app.py](../app.py). Find the named checks in [tests/test_security_v1.py](../tests/test_security_v1.py) and [tests/test_security_v2.py](../tests/test_security_v2.py).

Branch mainproject-test, revision b6aff16.

## SQL injection and query structure

### A-01 | Login query injection (V1)

**Risk**  Building a lookup from raw username text could change which account the database returned. A fallback query added another path around the intended check.

**Fix**  V1 removed the fallback. V2 routes sign-in through login(), which uses WHERE username=? with a separate parameter tuple. Werkzeug checks the stored password hash before a second factor can begin.

**Evidence**  test_a_queries checks that an apostrophe in a username does not establish identity. A legitimate account can still complete the sign-in flow.

### A-02 | Product search and sorting (V1)

**Risk**  Search text and a sort key entered the same database operation. Unrestricted SQL fragments could alter the query and its ordering.

**Fix**  /api/products/search calls product_results(). It binds the name and description LIKE patterns and accepts only name, price, stock, id or description. A fixed CASE chooses the ascending column, then id breaks ties.

**Evidence**  test_a_queries checks a normal search and a 400 for an unknown sort key. The percent characters for substring matching are part of a bound value.

### A-03 | Administrative user search (V1)

**Risk**  Unsafe username or email searching endangered sensitive records. A correctly formed query could still disclose private data to an unauthorized caller.

**Fix**  api_admin_user_search() requires admin_required and binds the two LIKE values independently. The SELECT lists the returned fields explicitly and excludes password hashes.

**Evidence**  test_a_queries checks an administrator can search text containing an apostrophe. Anonymous and regular callers are denied. Parameter binding and permission checks solve separate problems.

### Discussion question

**Why does sorting need special treatment?**

A placeholder binds a value. Selecting a column changes query structure. SecureShop keeps the column choices in fixed SQL and lets a validated value select a CASE branch.

## From database filters to HTML

### A-04 | Unsafe price filters (V1)

**Risk**  Price bounds and order_by could affect SQL structure. Even a numeric conversion can produce a non-finite value with no sensible price meaning.

**Fix**  api_product_filter() parses both bounds, checks math.isfinite and requires minimum at most maximum. product_results() binds BETWEEN values and applies the same fixed sorting policy as search.

**Evidence**  test_a_queries rejects malformed or reversed bounds and invalid sorting with 400. A valid filter produces three rows in the expected order.

### B-01 | Reflected cross-site scripting in search (V1)

**Risk**  The results page immediately echoed a query as trusted markup. A browser could interpret user text as active HTML in the store's origin.

**Fix**  templates/products.html uses Jinja's HTML autoescaping for the query. The browser displays the submitted characters as text. SQL parameter binding alone cannot protect the rendered page.

**Evidence**  test_b_escape looks for an escaped marker in the response. The reflection happens during the same request and needs no saved review.

### B-02 | Unsafe search preview (V1)

**Risk**  A preview reused a search term in a heading and a catalogue link. Inserting it into template source mixed user content with the page definition.

**Fix**  api_search_preview() keeps a fixed template and passes q as data. Jinja escapes the heading. url_for builds the catalogue URL with q as a query parameter and the template quotes the attribute.

**Evidence**  test_b_escape checks the escaped preview marker. Explain why constructing a URL and displaying HTML text are two different operations.

### Discussion question

**What is the difference between validation and escaping?**

Validation checks whether a value makes sense for a task, such as an ordered price range. Escaping represents text safely in a specific output context, such as HTML.

## Stored content and browser requests

### B-03 | Stored review markup (V1)

**Risk**  Review content survives in SQLite and appears to later visitors. One unsafe render could therefore affect many product page views.

**Fix**  templates/product.html removes the safe filter on review text. Jinja escapes each review at display time, including older rows already in storage.

**Evidence**  test_b_escape saves a marker and retrieves the product page. The escaped response demonstrates protection at the point where the browser receives the text.

### B-04 | Stored username in the admin view (V1)

**Risk**  A username chosen by a customer reaches a privileged reader. Trusting database content on the admin page gave that text a more sensitive execution context.

**Fix**  templates/admin_users.html renders the username with default escaping. Administrative authorization controls who sees the page. Escaping controls how its contents are interpreted.

**Evidence**  test_b_escape inspects the rendered admin page for the escaped stored name. The admin's permission to view a record does not make its contents trustworthy.

### C-01 | Forged cart changes (V1)

**Risk**  A blanket API exception left cart add, update and set-quantity exposed to unwanted browser submissions carrying session cookies.

**Fix**  V1 narrowed exceptions. V2 checks POST, PUT, PATCH and DELETE in csrf_protection(). It compares the session token with csrf_token or X-CSRFToken. Clients keep the same cookies and refresh tokens after sign-in steps.

**Evidence**  test_c_tokens rejects missing or wrong tokens with 400 and accepts a valid header. test_k_controls checks additional mutation routes. Quantity rules are covered by Member 3.

### Discussion question

**How do XSS and CSRF differ?**

Cross-site scripting (XSS) makes a page interpret content as code. Cross-site request forgery (CSRF) causes a browser to send an unwanted authenticated action. Script execution in the origin can undermine token protection.

## Profile privacy and local navigation

### D-01 | Profile enumeration by identifier (V1)

**Risk**  A profile ID identifies a record. Accepting it as sufficient authority could disclose another customer's account details.

**Fix**  owner_required resolves the signed-in account. api_user_profile() compares it with the requested ID on /api/users/<id>/profile. Even administrators use separate administrative views.

**Evidence**  test_d_ownership expects 401 without identity, 404 for another account and 200 for the owner. The positive control rules out a permanently disabled route.

### I-01 | Unrestricted destination (V2)

**Risk**  The store's redirect endpoint could send visitors away from the trusted site, making a misleading link appear legitimate.

**Fix**  /redirect passes url through safe_redirect_url(). It requires a local path beginning with a single slash and rejects schemes, hosts, backslashes, controls and percent-encoded path content. Unsafe input falls back to /.

**Evidence**  test_i_destinations checks the Location header for rejected destinations and verifies /cart remains usable. A redirect status alone cannot identify where the browser goes.

### I-02 | Redirect after registration (V2)

**Risk**  A completion message can make an unexpected external destination look like part of registration.

**Fix**  /register/complete uses the same validator for return_to. An absent parameter defaults to the login page. An explicitly unsafe destination falls back to the home page.

**Evidence**  test_i_destinations checks external and ambiguous inputs as well as a local cart path. This is a navigation control. Account activation is a separate step.

### Discussion question

**Why return 404 for a different customer's record?**

The caller is authenticated, but the object is outside their permitted set. A generic missing-record response avoids confirming the presence of a different account through this lookup.

## Sign-in navigation and deployment defaults

### I-03 | Redirect after sign-in (V2)

**Risk**  A destination supplied before authentication might be reused several steps later. A successful login could end on an unrelated site.

**Fix**  The form login flow keeps the destination through the pending challenge. verify_2fa() passes the destination through safe_redirect_url() at the final redirect after session renewal.

**Evidence**  test_i_destinations completes the second factor for /login and /login/debug. An external destination becomes / and a local /cart destination survives.

### K-01 | Diagnostic and configuration disclosure (V2)

**Risk**  Diagnostic endpoints, detailed errors and a predictable signing secret weakened confidentiality and trust in the session.

**Fix**  Debug defaults off. Diagnostic APIs are removed and unexpected API errors return a generic 500. Local startup generates an ephemeral secret by default. Production requires a shared random SECRET_KEY of at least 32 characters.

**Evidence**  test_k_controls checks 404 for config, env, db and session diagnostics. test_k_error_redaction checks the 500 body. Previously disclosed keys need rotation before deployment.

### K-02 | Inconsistent response protections (V2)

**Risk**  Exempting JSON routes left browser and caching behavior dependent on which endpoint returned the response.

**Fix**  set_security_headers() applies no-store, nosniff, DENY framing, a referrer policy and Content Security Policy to HTML and APIs. Production adds HSTS. The application grants no cross-origin read access.

**Evidence**  test_k_controls samples HTML, API success and error headers, including absence of Access-Control-Allow-Origin. Verify HTTPS and headers again at the deployed reverse proxy.

### Discussion question

**Does a Content Security Policy eliminate XSS?**

The current policy still permits inline scripts and styles for UI compatibility. Keep contextual escaping and test a stricter policy against the real interface before deployment.
