# SecureShop | Member 3 | Checkout and order integrity

What makes a purchase valid?

Follow one item from a cart change to a paid order. Identify who controls the price, when a coupon is consumed and why only the owner of a paid order can receive one refund.

## Trace the transaction

Open process_checkout() in app.py. Point to the write reservation, fresh account, validated products, coupon check, order and item inserts, stock update, coupon counter, debit, audit record and commit. The session cart clears after commit.

## Explain the limits

SQLite serializes writers and the tests do not measure production load. REAL amounts still use application rounding. Integer minor units could improve precision. Reconcile historical orders, balances and coupon counters before permitting real refunds.

## Close the team presentation

Member 1 established identity and permissions. Member 2 protected requests and rendering. The final purchase uses current server data and one transaction. For evidence, show the paid order, its line item, remaining stock and balance together.

## Evidence and scope

V1 covered 20 entries (A-G) with 12 passing tests. V2 revisited them and covered 25 more (H-P). The combined suite passed 57 tests in a fresh local copy. These are guide entries, some with shared causes. The results cover local scenarios only.

Sources: [SECURITY_REPORT_V1.md](../SECURITY_REPORT_V1.md), [SECURITY_REMEDIATION_REPORT_V2.md](../SECURITY_REMEDIATION_REPORT_V2.md) and [app.py](../app.py). Find the named checks in [tests/test_security_v1.py](../tests/test_security_v1.py) and [tests/test_security_v2.py](../tests/test_security_v2.py).

Branch mainproject-test, revision b6aff16.

## Cart quantities and stock

### J-03 | Negative cart updates (V2)

**Risk**  A negative line could reduce the apparent basket total or reverse the intended effect of an inventory update. A partially applied batch could also leave a different cart than the shopper requested.

**Fix**  change_cart() stages updates in a copy, checks every entry and replaces the session cart only after the entire batch passes. It rejects duplicate product IDs and caps the cart at 100 distinct items.

**Evidence**  test_j_n_cart submits a batch with one valid and one invalid edit. The original cart remains unchanged. This is an all-or-nothing session update.

### N-01 | Quantity outside the allowed range (V2)

**Risk**  Even if one field looks valid, repeated additions could exceed stock. J-03 describes the business impact while N-01 describes the range check.

**Fix**  positive_int() requires a positive quantity. Add includes the existing line before comparing the result with stock and the 999-unit cap. Only the HTML update path treats the string zero as removal.

**Evidence**  test_j_n_cart checks negative, zero and excessive API values and a valid stock boundary. The removal exception belongs to the storefront form.

### N-02 | Fractional or ambiguous quantities (V2)

**Risk**  Coercing values into integers could silently truncate a fraction or treat a boolean as one item. The customer and server could disagree on the order.

**Fix**  positive_int() accepts an actual integer or canonical positive decimal digits. It rejects fractions, booleans, scientific notation, structured input and leading zeros before the range check.

**Evidence**  test_j_n_cart checks values including 1.5, true and the text 1.0. test_n_admin_inputs also covers invalid stock and non-finite price inputs.

### Discussion question

**Why validate stock twice?**

A cart records intent. Stock may change while the shopper browses. change_cart() gives immediate feedback and process_checkout() reads current stock again inside the purchase transaction.

## Request meaning and financial permissions

### N-03 | Missing quantity treated as a valid edit (V2)

**Risk**  Silently choosing a quantity for an incomplete replacement request could overwrite an existing line without an explicit choice.

**Fix**  Add means one more item by default. Set-quantity requires a quantity and a valid product ID. Bulk update requires actual changes in a supported structure. Malformed input is rejected before saving.

**Evidence**  test_j_n_cart confirms add succeeds without quantity while incomplete set-quantity returns 400. The existing line stays unchanged.

### J-01 | Unauthorized store credit (V2)

**Risk**  Allowing customers to increase their own balances would let them pay with credit the store never issued.

**Fix**  /api/apply-store-credit requires an administrator and a valid request token. It validates the target ID, rounds a finite amount, requires a positive grant and limits the resulting balance to 1,000,000. Profile updates exclude credit.

**Evidence**  test_j_credit checks 401, 403 and admin success. A five-unit grant changes 500 to 505. Negative, non-finite and excessive grants leave 505 intact.

### J-02 | Coupon preview discloses private data (V2)

**Risk**  Separate errors for unknown, assigned and below-minimum coupons could disclose whether a code exists or belongs to someone else.

**Fix**  /api/apply-coupon calculates a subtotal from the cart and calls eligible_coupon(). Ineligible previews return the same 400 message. Success returns only valid, code and discount_percent.

**Evidence**  test_l_m_checkout compares the error bodies and checks the exact success fields. Neither the assigned address nor the redemption count appears in the preview.

### Discussion question

**Why can a preview and a checkout give different results?**

A preview describes eligibility at that instant. It makes no reservation. A different purchase, a changed cart or expiry can affect eligibility before checkout.

## Pricing and eligibility

### L-01 | Customer controls the unit price (V2)

**Risk**  Accepting a submitted price or total would allow underpayment. Accepting a submitted owner could also attach the purchase to another account.

**Fix**  /checkout and /api/checkout call process_checkout(). It reloads the verified account and current products, computes the subtotal from database prices and quantities, and records the actual unit price in order_items.

**Evidence**  test_l_m_checkout provides conflicting client values. The stored order belongs to account 3, the unit price stays $15 and the stock decreases by one.

### L-02 | Customer controls the discount (V2)

**Risk**  A client-calculated discount could reduce the charge beyond what the coupon permits, even with correct product prices.

**Fix**  The server accepts a coupon code and obtains the percentage from the eligible database record. It rounds the discount and total to two decimals and verifies sufficient fresh credit before writing the order.

**Evidence**  test_l_m_checkout verifies the $13.50 total and $486.50 balance. test_m_transaction_failure checks rejected purchases leave no orders and no coupon use.

### M-02 | Coupon assigned to another customer (V2)

**Risk**  A valid coupon code alone cannot establish that the buyer qualifies for a targeted offer.

**Fix**  eligible_coupon() compares assigned_email with the current account email case-insensitively. It also checks expiry, minimum subtotal, remaining uses and a percentage from 1 to 100. Preview and checkout share these rules.

**Evidence**  test_l_m_checkout checks ineligible offers at both stages and verifies zero orders before the eligible purchase. Changing an account email requires reactivation.

### Discussion question

**How do we know the server charged the right amount?**

In the fixture, one item costs $15.00. Ten percent saves $1.50. The order total is $13.50, credit falls from $500.00 to $486.50 and stock falls from 100 to 99.

## Redemption and paid order records

### M-01 | Repeated or concurrent coupon use (V2)

**Risk**  Two purchases might both observe one available redemption if checking and consuming it were separate operations.

**Fix**  Checkout increments usage_count only while it is below max_uses. It checks that one row changed and sets is_used when the limit is reached. Order, items, stock, redemption, debit and audit entry commit together.

**Evidence**  test_l_m_checkout rejects repeat use. tests/test_race.py submits two concurrent storefront purchases and observes one discounted order. This test covers the single-use scenario.

### O-01 | Order creation outside checkout (V2)

**Risk**  A separate confirmation endpoint could create an order without the required stock, payment and coupon checks.

**Fix**  POST /api/order/confirm now reads an existing purchase. It validates order_id, owner, paid status and the existence of a line item. Only checkout performs purchase writes.

**Evidence**  test_o_order_workflow gets 400 without an order ID, confirms a real $15 order and gets 404 for another customer. Confirmation does not charge the buyer a second time.

### D-02 | Another customer's order details (V1)

**Risk**  Looking up an order by ID alone could disclose purchase history and item data to someone who did not place it.

**Fix**  api_order_detail() scopes the order lookup to the authenticated owner before loading order_items. Administrative listing uses a separate permission check. This closes an insecure direct object reference (IDOR).

**Evidence**  test_d_ownership checks anonymous 401, another account 404 and owner 200. The same rule applies to an administrator using the personal route.

### Discussion question

**What does BEGIN IMMEDIATE contribute?**

SQLite reserves the write transaction before the application reads mutable purchase state. A competing writer must wait or fail. The application still needs eligibility checks, conditional updates and rollback on failure.

## Order history and refunds

### O-02 | Unscoped recent orders (V2)

**Risk**  A global latest-orders feed exposed purchase records across accounts. A small result limit alone would still disclose other customers' orders.

**Fix**  /api/orders/latest requires identity and filters by user_id before sorting by descending ID and returning at most ten rows. A customer with no orders receives an empty list.

**Evidence**  test_o_order_workflow observes 401 for anonymous access, one entry for the buyer and an empty list for another account. Check the returned rows as well as the status.

### D-03 | Cancellation by a different user (V1)

**Risk**  A caller who could cancel any order could interfere with another customer's purchase and trigger an unauthorized refund.

**Fix**  api_order_cancel() starts BEGIN IMMEDIATE and selects by order ID and owner ID. It changes the owned row and credits the recorded buyer using the stored order amount in the same transaction.

**Evidence**  test_d_ownership checks denied calls leave credit at 500. One permitted cancellation refunds 10, taking the balance to 510. A repeat returns 409.

### O-03 | Refund without a paid purchase (V2)

**Risk**  The earlier check excluded cancelled orders alone. A pending order could still generate credit even though no payment had been collected.

**Fix**  V2 explicitly requires paid status. A valid cancellation moves paid to cancelled and credits the balance once. Any other state returns 409. This handler does not restore inventory or coupon uses.

**Evidence**  test_o_order_workflow changes a fixture order to pending. The attempted cancellation returns 409 and credit stays at 485. Use D-03 for the separate repeat-refund check.

### Discussion question

**Why are D-03 and O-03 separate checks?**

D-03 asks who owns the purchase. O-03 asks whether its current state permits a refund. An owner can still hold an unpaid order. Both checks must pass inside the same transaction.
