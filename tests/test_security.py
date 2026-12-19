import sys, os, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
os.environ["AUDIT_LOG"] = os.path.join(tempfile.gettempdir(), "finserve_test_audit.log")
import vulnerable_app as V, secure_app as S

def login(c, u, p, **kw):
    return c.post("/login", json={"username": u, "password": p, **kw})

# ---- IDOR ----
def test_idor_vulnerable():
    c = V.create_app().test_client(); t = login(c, "alice", "alicepw").json["token"]
    assert c.get("/accounts/2", headers={"X-Token": t}).json["owner"] == "bob"   # alice reads bob's data

def test_idor_fixed():
    app = S.create_app(); c = app.test_client(); t = login(c, "alice", "alicepw").json["token"]
    ids = app.config["ACCOUNT_IDS"]
    assert c.get(f"/accounts/{ids['alice']}", headers={"X-Token": t}).status_code == 200
    assert c.get(f"/accounts/{ids['bob']}", headers={"X-Token": t}).status_code == 404

# ---- Stored XSS ----
PAYLOAD = "<script>alert(document.cookie)</script>"
def test_xss_vulnerable():
    c = V.create_app().test_client(); t = login(c, "alice", "alicepw").json["token"]
    c.post("/profile", json={"bio": PAYLOAD}, headers={"X-Token": t})
    assert PAYLOAD in c.get("/admin/support/alice").get_data(as_text=True)

def test_xss_fixed():
    c = S.create_app().test_client(); t = login(c, "alice", "alicepw").json["token"]
    c.post("/profile", json={"bio": PAYLOAD}, headers={"X-Token": t})
    at = login(c, "admin", "adminpw", mfa=S.totp(S.MFA_SECRET)).json["token"]
    r = c.get("/admin/support/alice", headers={"X-Token": at})
    assert PAYLOAD not in r.get_data(as_text=True) and "&lt;script&gt;" in r.get_data(as_text=True)
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]

# ---- Brute force + MFA ----
def test_bruteforce_vulnerable_no_limit():
    c = V.create_app().test_client()
    assert all(login(c, "alice", "x").status_code == 401 for _ in range(20))

def test_bruteforce_fixed_throttled():
    c = S.create_app().test_client()
    codes = [login(c, "alice", "wrong").status_code for _ in range(7)]
    assert codes[-1] == 429

def test_admin_requires_mfa():
    c = S.create_app().test_client()
    assert login(c, "admin", "adminpw").status_code == 401
    assert login(c, "admin", "adminpw", mfa=S.totp(S.MFA_SECRET)).status_code == 200
