# Incident Response Playbook (6 steps)
1. **Preparation** - IR team + contacts, SIEM alerts, immutable (WORM) log storage, backups tested.
2. **Identification** - SIEM alert triage; confirm scope (which accounts/assets, what time window).
3. **Containment** - Revoke tokens/sessions, disable compromised IAM keys, isolate host to quarantine VLAN.
4. **Eradication** - Remove malware/backdoors, rotate ALL secrets in vault, patch root cause.
5. **Recovery** - Restore from clean backup, monitor closely for 7-14 days, staged return to service.
6. **Lessons Learned** - Post-mortem within 5 days, update detections and controls.
## Scenario drill: IDOR data exposure
Alert: ACCESS_DENIED spike -> Identify attacker token -> Contain: revoke token, block IP at WAF -> Eradicate: confirm ownership checks deployed -> Recover -> Notify per regulation -> Lessons.
