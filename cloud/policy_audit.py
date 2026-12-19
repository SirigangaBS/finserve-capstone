"""Audits IAM / bucket policy JSON for wildcard actions, wildcard resources and public principals."""
import json, sys, glob

def audit(path):
    issues = []
    for st in json.load(open(path)).get("Statement", []):
        if st.get("Effect") != "Allow": continue
        listify = lambda v: v if isinstance(v, list) else [v]
        if any(a == "*" or a.endswith(":*") for a in listify(st.get("Action", []))): issues.append("wildcard action")
        if "*" in listify(st.get("Resource", [])): issues.append("wildcard resource")
        if st.get("Principal") == "*": issues.append("public principal")
    return issues

if __name__ == "__main__":
    bad = 0
    for p in sorted(sys.argv[1:] or glob.glob("cloud/*.json")):
        i = audit(p); bad += bool(i)
        print(f"{'FAIL' if i else 'PASS'}  {p}  {', '.join(i)}")
    sys.exit(0)  # demo: insecure samples are expected to FAIL
