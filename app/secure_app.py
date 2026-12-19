"""FinServe Portal - HARDENED version. Implements Phase 2/3 remediations."""
import os, time, uuid, json, html, hmac, struct, secrets
from collections import defaultdict, deque
from flask import Flask, request, jsonify, make_response
from werkzeug.security import generate_password_hash, check_password_hash

MAX_FAILS, WINDOW = 5, 60          # brute-force throttle: 5 fails / 60s
AUDIT_LOG = os.environ.get("AUDIT_LOG", "audit.log")
MFA_SECRET = os.environ.get("ADMIN_MFA_SECRET", "demo-secret-from-vault")  # from env/vault, never source

def totp(secret, t=None, step=30):
    c = int((t or time.time()) // step)
    h = hmac.new(secret.encode(), struct.pack(">Q", c), "sha1").digest()
    o = h[-1] & 15
    return f"{(struct.unpack('>I', h[o:o+4])[0] & 0x7fffffff) % 10**6:06d}"

def audit(event, **kw):
    with open(AUDIT_LOG, "a") as f:
        f.write(json.dumps({"ts": time.time(), "event": event, "ip": request.remote_addr, **kw}) + "\n")

def create_app():
    app = Flask(__name__)
    users = {"alice": {"h": generate_password_hash("alicepw"), "role": "customer"},
             "bob": {"h": generate_password_hash("bobpw"), "role": "customer"},
             "admin": {"h": generate_password_hash("adminpw"), "role": "admin"}}
    tokens, profiles, fails = {}, {}, defaultdict(deque)
    a1, a2 = str(uuid.uuid4()), str(uuid.uuid4())                  # UUIDs, not sequential
    accounts = {a1: {"owner": "alice", "balance": 5000}, a2: {"owner": "bob", "balance": 9000}}
    app.config["ACCOUNT_IDS"] = {"alice": a1, "bob": a2}

    @app.after_request
    def headers(r):                                                 # CSP + hardening headers
        r.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; object-src 'none'"
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        return r

    @app.post("/login")
    def login():
        d = request.get_json(force=True); u = d.get("username", ""); key = (request.remote_addr, u)
        q = fails[key]
        while q and time.time() - q[0] > WINDOW: q.popleft()
        if len(q) >= MAX_FAILS:
            audit("BRUTE_FORCE_BLOCKED", user=u); return jsonify(error="too many attempts"), 429
        rec = users.get(u)
        if not rec or not check_password_hash(rec["h"], d.get("password", "")):
            q.append(time.time()); audit("LOGIN_FAIL", user=u); return jsonify(error="invalid"), 401
        if rec["role"] == "admin" and d.get("mfa") != totp(MFA_SECRET):   # MFA for privileged roles
            audit("MFA_FAIL", user=u); return jsonify(error="mfa required"), 401
        t = secrets.token_urlsafe(32); tokens[t] = u
        audit("LOGIN_OK", user=u); return jsonify(token=t)

    @app.get("/accounts/<acc_id>")
    def account(acc_id):
        user = tokens.get(request.headers.get("X-Token"))
        if not user: return jsonify(error="auth"), 401
        acc = accounts.get(acc_id)
        if not acc or acc["owner"] != user:                         # server-side ownership check
            audit("ACCESS_DENIED", user=user, resource=acc_id); return jsonify(error="not found"), 404
        return jsonify(acc)

    @app.post("/profile")
    def profile():
        user = tokens.get(request.headers.get("X-Token"))
        if not user: return jsonify(error="auth"), 401
        bio = str(request.get_json(force=True).get("bio", ""))
        if len(bio) > 500: return jsonify(error="too long"), 400   # input validation
        profiles[user] = bio; return jsonify(ok=True)

    @app.get("/admin/support/<user>")
    def support_view(user):
        who = tokens.get(request.headers.get("X-Token"))
        if not who or users[who]["role"] != "admin": return jsonify(error="forbidden"), 403
        body = f"<h1>Profile: {html.escape(user)}</h1><div>{html.escape(profiles.get(user, ''))}</div>"  # output encoding
        return make_response(f"<html><body>{body}</body></html>")
    return app

if __name__ == "__main__":
    create_app().run(port=5002)
