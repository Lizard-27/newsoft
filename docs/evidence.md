# Attack evidence report · developer baseline

The tests in test_shop.py and test_protocols.py use Flask's in-process test client with CSRF enabled and a fresh SQLite database per test. No external system is contacted. All 20 tests passed. The adjacent [test run](tests.txt) and [static analysis](bandit.txt) record the machine output. Rerun using README.md after each change.

| Test | Observation asserted |
|---|---|
| storefront | Search excludes unrelated beans, a missing item returns 404, three bags cost $55.50 and quantity zero removes the line. |
| credit_coupon_receipt | Two newsletter submissions yield one coupon. Reapplying it and supplying a client price still produces $31.45 for two $18.50 bags. Balance $68.55, stock 28, one receipt. A different buyer sees 404 and cannot use the personal offer. |
| checkout_boundaries | Invalid counts return 400. Overspending, missing review and stale price produce 409. Credit remains $100. |
| simultaneous_payment | Two concurrent requests share the reviewed cart. One 302 and one 409, one order and $84 left. |
| admin | Customer reads and writes receive 403. Staff can create a product and a coupon. Disabling a customer revokes their current session. |
| browser_controls | Missing CSRF returns 400. Wrong method returns 405. Profile markup renders escaped. Role remains unchanged. A quoted search renders normally. An overlong email local part returns 400. Two browser headers are checked. |
| challenge_limit | The fifth wrong verification invalidates the challenge. The previous valid code then receives 403. |
| session_expiry | Expired access redirects to login. Newsletter mutation leaves zero coupons. |
| key_and_totp | Reusing the enrollment time step leaves the session pending. A fresh test fixture accepts the valid code. A mismatched origin is rejected and localhost registration options contain a challenge. |
| behavior | A synthetic 800 ms interval against six samples near 100 ms yields an anomaly notice. |


| Test | Observation asserted |
|---|---|
| coupon_replacement | A $16 bag with 10%, 20%, then 10% yields $14.40, $12.80, $14.40. Disabling the last offer before payment results in 409 and zero orders. |
| atomic_rollback | A temporary database trigger interrupts insertion. Inventory remains 30, credit remains $100, no order exists and the $16 cart remains. |
| policy_boundaries | A nearby mapped site passes at 08:00 and 17:00. Closing time, unknown and distant peers fail. Public browsing and logout stay available. |
| policy_inventory | All normal endpoints are classified. Signed-out customers are redirected from protected pages. |
| admin_revokes_pending | Disabling then enabling a customer discards the earlier pending verification. Its code cannot sign in. |
| network_notice | A fixture with an earlier network address produces a change notice on the next successful login. |
| mail_delivery | Mock SMTP failure returns 503 and rolls back signup. A subsequent success sends the personal coupon once. A login uses the verification template. |
| response_headers | Seven responses across public, member, restricted, missing and static resources carry the asserted browser controls. |
| passkey_roundtrip | A software authenticator completes enrollment and sign-in against WebAuthn. The counter advances to one. |
| signed_local_federation | A temporary IdP key signs test assertions. The intended audience succeeds. A different audience and duplicate assertion ID receive 403. |

## Developer findings and retests

**D01 · Email length.** Registration previously returned 302 for a local part of 70 characters. This exceeded the intended input policy. Strict email validation now returns 400 in browser_controls. No escalation of privileges was observed.

**D02 · Pending sign-ins.** During code review, authenticated sessions were deleted on account disable while pending challenges were left to expire. The updated admin handler deletes both by account identifier. The admin_revokes_pending test confirms a previous code cannot complete sign-in after re-enabling the account. The impact is a precautionary assessment. There was no observed account takeover.

**D03 · Route policy.** The initial endpoint list required developers to remember each new private handler. The current policy rejects unclassified handlers and policy_inventory checks the route table. This improves maintainability. It is not evidence of a previously exposed customer record.

## Scope and limits

Bandit found no issues in four application modules. Semgrep 1.190.0 ran two custom checks for formatted SQL and debug configuration over the same four files with zero findings. The limited rule set cannot establish absence of defects. See bandit.txt, semgrep.json, rules.yml and tests.txt. The OneLogin toolkit emitted datetime deprecation warnings during the passing local SAML test.

These are deterministic developer checks. The site uses local test credit and isolated fixtures. No other person's system, real payment account, physical authenticator, external IdP or mailbox was tested. No ZAP or Burp result, independent team exercise or full set of naive comparison demonstrations is claimed.
