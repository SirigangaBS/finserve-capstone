"""FinServe Portal - VULNERABLE baseline (Phase 2/3 findings). LOCAL LAB USE ONLY.
Flaws: IDOR, stored XSS, no rate limit/MFA, hardcoded secrets, plaintext passwords."""
import secrets
from flask import Flask, request, jsonify

DB_PASSWORD = "Fin$erve_Prod_2026"      # FLAW: hardcoded credential
API_KEY = "AKIA-DEMO-HARDCODED-KEY"     # FLAW: secret in source

def create_app():
    app = Flask(__name__)
    users = {"alice": "alicepw", "bob": "bobpw", "admin": "adminpw"}   # FLAW: plaintext
    tokens, profiles = {}, {}
    accounts = {1: {"owner": "alice", "balance": 5000},
                2: {"owner": "bob", "balance": 9000}}                  # FLAW: sequential IDs

    @app.post("/login")
    def login():                                   # FLAW: no throttling, no MFA
        d = request.get_json(force=True)
        if users.get(d.get("username")) == d.get("password"):
            t = secrets.token_hex(16); tokens[t] = d["username"]
            return jsonify(token=t)
        return jsonify(error="invalid"), 401

    @app.get("/accounts/<int:acc_id>")
    def account(acc_id):                           # FLAW: IDOR - no ownership check
        if request.headers.get("X-Token") not in tokens:
            return jsonify(error="auth"), 401
        return jsonify(accounts.get(acc_id, {}))

    @app.post("/profile")
    def profile():
        user = tokens.get(request.headers.get("X-Token"))
        if not user: return jsonify(error="auth"), 401
        profiles[user] = request.get_json(force=True).get("bio", "")
        return jsonify(ok=True)

    @app.get("/admin/support/<user>")
    def support_view(user):                        # FLAW: stored XSS - raw HTML output
        return f"<html><body><h1>Profile: {user}</h1><div>{profiles.get(user,'')}</div></body></html>"
    return app

if __name__ == "__main__":
    create_app().run(port=5001)
