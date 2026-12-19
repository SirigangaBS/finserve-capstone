"""Mini SIEM pipeline: reads JSON-lines audit log, raises alerts for brute force, MFA failures, IAM edits."""
import json, sys, time
from collections import defaultdict

BRUTE_THRESHOLD, WINDOW = 5, 60

def analyze(lines):
    alerts, fails = [], defaultdict(list)
    for ln in lines:
        e = json.loads(ln); ev = e["event"]
        if ev == "LOGIN_FAIL":
            k = (e["ip"], e.get("user")); fails[k] = [t for t in fails[k] if e["ts"] - t <= WINDOW] + [e["ts"]]
            if len(fails[k]) == BRUTE_THRESHOLD: alerts.append(("HIGH", f"Brute force on '{k[1]}' from {k[0]}"))
        elif ev == "MFA_FAIL": alerts.append(("MEDIUM", f"MFA failure for '{e.get('user')}'"))
        elif ev == "BRUTE_FORCE_BLOCKED": alerts.append(("HIGH", f"Throttle triggered for '{e.get('user')}'"))
        elif ev == "IAM_POLICY_EDIT": alerts.append(("CRITICAL", f"IAM policy changed by {e.get('user')}: {e.get('policy')}"))
        elif ev == "ACCESS_DENIED": alerts.append(("MEDIUM", f"Possible IDOR probe by '{e.get('user')}' on {e.get('resource')}"))
    return alerts

if __name__ == "__main__":
    if len(sys.argv) > 1: data = open(sys.argv[1]).read().splitlines()
    else:  # built-in demo log
        t = time.time()
        data = [json.dumps({"ts": t + i, "event": "LOGIN_FAIL", "ip": "10.0.0.9", "user": "alice"}) for i in range(6)]
        data.append(json.dumps({"ts": t + 9, "event": "IAM_POLICY_EDIT", "ip": "10.0.0.5", "user": "dev1", "policy": "app-role"}))
    for sev, msg in analyze(data): print(f"[{sev}] {msg}")
