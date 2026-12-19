"""Finds hardcoded credentials (Phase 4 post-exploitation risk). Usage: python scripts/secrets_scan.py app/"""
import re, sys, pathlib
PATTERNS = {"AWS-style key": r"AKIA[-A-Z0-9]{8,}", "password assignment": r"(?i)(password|passwd|secret|api_key)\s*=\s*[\"'][^\"']{6,}[\"']"}
for f in pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".").rglob("*.py"):
    for n, line in enumerate(f.read_text().splitlines(), 1):
        if "os.environ" in line: continue
        for name, rx in PATTERNS.items():
            if re.search(rx, line): print(f"[{name}] {f}:{n}: {line.strip()[:80]}")
