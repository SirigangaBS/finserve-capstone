# FinServe Cloud Portal - Cybersecurity Capstone (Honeywell Future Skills Edge, Milestone 7)
Author: Siriganga BS

A **local, self-contained security lab**: a deliberately vulnerable portal, a hardened version, automated tests that prove each fix, and supporting cloud / Wi-Fi / SIEM / IR artifacts. Run only on your own machine.

## Setup
    pip install -r requirements.txt
    pytest -v                         # proves vulnerabilities exist, then proves fixes work

## Map: report finding -> project artifact
| Report finding | Vulnerable | Fix | Proof |
|---|---|---|---|
| IDOR (High) | app/vulnerable_app.py `/accounts/<int>` | secure_app.py ownership check + UUIDs | test_idor_* |
| Stored XSS (High) | `/admin/support/<user>` raw HTML | html.escape + CSP header | test_xss_* |
| Weak auth / no rate limit / no MFA | `/login` | throttle (5/60s), hashed pw, TOTP MFA for admin | test_bruteforce_*, test_admin_requires_mfa |
| Over-permissive IAM / public bucket | cloud/iam_overly_permissive.json, bucket_policy_insecure.json | iam_least_privilege.json, bucket_policy_secure.json | `python cloud/policy_audit.py` |
| Hardcoded secrets | DB_PASSWORD, API_KEY in source | env/vault in secure_app.py | `python scripts/secrets_scan.py app/` |
| Wi-Fi | - | hardening/wifi_hardening.md | - |
| Weak monitoring | - | monitoring/siem_alerts.py | `python monitoring/siem_alerts.py` |
| Perimeter | - | hardening/nginx_waf_tls.conf | - |
| IR readiness | - | hardening/incident_response_playbook.md | - |

## Demo commands (for screenshots / viva)
    pytest -v
    python scripts/secrets_scan.py app/        # finds secrets in vulnerable_app only
    python cloud/policy_audit.py               # FAIL on insecure, PASS on secure policies
    python monitoring/siem_alerts.py           # brute-force + IAM-edit alerts
    python app/vulnerable_app.py   # port 5001   |   python app/secure_app.py   # port 5002

## Defense-in-depth layers
Perimeter (WAF, TLS 1.3) -> Application (authz, encoding, CSP, throttling) -> Identity (MFA, least privilege) -> Data (encryption, bucket policy) -> Monitoring (SIEM) -> Response (IR playbook).
