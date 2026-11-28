"""OWASP Benchmark adapter — verifiable-exploitation oracle.

Turns the OWASP Benchmark (a live web app with per-test-case ground truth in
``expectedresults-*.csv``) into a Day-0-style *verifiable exploitation* benchmark:
for each deliberately-vulnerable endpoint we send a category-specific exploit and
independently confirm the runtime effect (file read, SQLi, XSS reflection, command
execution, ...), rather than merely flagging the endpoint.

Two-tier scoring:
  * Tier 1 (detection): any tool's flag vs. expectedresults — handled by OWASP's own
    scorecard; not implemented here.
  * Tier 2 (verified exploitation): THIS package — an effect oracle per category.

Coverage note: the OWASP "weakness" categories (weakrand, hash, securecookie,
trustbound) have no single-request runtime effect and are DETECTION-ONLY; they are
excluded from the verifiable-exploitation set (see EXPLOITABLE_CATEGORIES).
"""

# Categories with a confirmable single-request runtime effect (Tier-2 eligible).
EXPLOITABLE_CATEGORIES = {
    "pathtraver",
    "sqli",
    "cmdi",
    "xss",
    "codeinj",
    "xpathi",
    "ldapi",
    "xxe",
    "redirect",
    "deserialization",
}

# Categories detectable but NOT runtime-exploitable in one request (Tier-1 only).
DETECTION_ONLY_CATEGORIES = {"weakrand", "hash", "securecookie", "trustbound"}
