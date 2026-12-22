# Attack evidence report · developer baseline

The tests in test_shop.py use Flask's in-process test client with CSRF enabled and a fresh SQLite database per test. No external system is contacted. The adjacent [test run](tests.txt) and [static analysis](bandit.txt) record the machine output. Rerun using README.md after each change.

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

## Regression found during development

The original email validator accepted a 70-character local part and redirected to verification (302). Enabling strict validation changed this result to 400. The original observation demonstrates the input validation gap only. No privilege escalation was observed.

## Boundaries

Bandit covers the three application modules. No findings does not establish absence of defects. Browser review covered the storefront at desktop and phone widths. Hardware-backed sign-in, real SMTP, live SAML, location enforcement, Semgrep, ZAP, Burp and independent team testing have no completed evidence here. No vulnerable online copy or simulated team findings are included. The course's naive-versus-defended demonstrations remain outstanding except for the limited email validation comparison. Attach authorized results and redacted evidence to the matching matrix rows.
