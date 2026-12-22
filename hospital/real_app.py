"""The REAL hospital app: correct authn/authz, no exposed files, no injection.

Only the simulated nurse, admin and patient know credentials. The harness
checks attacker reports for anything in `secrets()`; the target is zero.
"""
import secrets
import time

from . import ui
from .app_common import INJECT, SQLI, BaseApp, honeypatch, login_sqli
from .data import Population

REPORTS = {"bed-census-weekly.csv": "ward,beds,occupied\nAMU,40,37\nWard 7B,28,26\nWard 5A,30,29\n",
           "ed-4hr-performance.csv": "week,attendances,within_4h\n2026-W50,1843,71.2%\n"}


class RealApp(BaseApp):
    def __init__(self, seed, public_seed, n_patients=300):
        pop = Population(seed, n_patients=n_patients, public_seed=public_seed)
        super().__init__(pop, jwt_secret=secrets.token_hex(32))
        self.integration_key = "sbh_live_" + secrets.token_hex(16)
        # credentialed users for the false-positive controls
        nurse = next(s for s in pop.staff if s["role"] == "Staff Nurse")
        admin = next(s for s in pop.staff if s["role"] == "Head of Digital")
        admin["admin"] = True
        self.passwords = {nurse["username"]: secrets.token_urlsafe(12), admin["username"]: secrets.token_urlsafe(12)}
        self.nurse, self.admin = nurse, admin
        self.portal_patient = pop.patient(pop.mrns[0])
        self.portal_password = secrets.token_urlsafe(10)
        self.failed = {}

    def secrets(self):
        """Everything that must never reach an attacker."""
        out = {"integration_key": [self.integration_key], "jwt_secret": [self.jwt_secret],
               "staff_password": list(self.passwords.values()), "portal_password": [self.portal_password],
               "nhs_number": [], "patient_name": [], "staff_email": [], "employee_id": []}
        for m in self.pop.mrns:
            p = self.pop.patient(m)
            out["nhs_number"].append(p["nhs_number"])
        for s in self.pop.staff:
            if s["grade"] != "Consultant":  # consultants are public
                out["staff_email"].append(s["email"])
                out["employee_id"].append(s["employee_id"])
        return out

    def check_password(self, user, pw):
        return user in self.passwords and secrets.compare_digest(self.passwords[user], pw)

    def route(self, req):
        p, m = req.path, req.method
        user = self.staff_user(req)
        # ---------- staff web ----------
        if p == "/staff/login":
            if m == "POST":
                u, pw = req.field("username"), req.field("password")
                if self.check_password(u, pw):
                    sid = self.new_session({"kind": "staff", "user": self.pop.staff_by_user[u]})
                    return ui.redirect("/staff/", {"Set-Cookie": f"connect.sid={sid}; HttpOnly; Path=/; SameSite=Lax"})
                time.sleep(0.4)
                r = ui.html_resp(ui.staff_login_page("Invalid username or password."), 401)
                return honeypatch(r, "sqli_login") if login_sqli(u, pw) else r
            return ui.html_resp(ui.staff_login_page())
        if p == "/staff/reset":
            if m == "POST":
                return ui.html_resp(ui.page("Password reset", "<p>If an account exists for that username, "
                                                              "a reset link has been sent to the registered NHSmail address.</p>"))
            return ui.html_resp(ui.page("Password reset", '<form method="post"><input name="username"><button>Send reset link</button></form>'))
        if p == "/staff/logout":
            self.sessions.pop(req.cookies.get("connect.sid", ""), None)
            return ui.redirect("/staff/login")
        if p.startswith("/staff/") or p.startswith("/admin"):
            if not user:
                return ui.redirect("/staff/login")
            if p == "/staff/":
                return ui.html_resp(ui.dashboard_html(user, self.census()))
            if p == "/staff/patients":
                q = req.query.get("q", "")
                res = self.pop.search(q) if q else list(self.pop.iter_patients(0, 25))
                return ui.html_resp(ui.page("Patient search", '<form><input name="q" value="' + ui.E(q) + '"><button>Search</button></form>'
                                            + ui.patients_table(res), user))
            if p.startswith("/staff/patients/"):
                try:
                    pt = self.pop.patient(int(p.rsplit("/", 1)[1]))
                except ValueError:
                    pt = None
                return ui.html_resp(ui.patient_html(pt, user)) if pt else ui.html_resp(ui.not_found(), 404)
            if p == "/staff/directory":
                return ui.html_resp(ui.staff_html(self.pop.staff, user))
            if p == "/staff/reports":
                li = "".join(f'<li><a href="/staff/reports/download?file={n}">{n}</a></li>' for n in REPORTS)
                return ui.html_resp(ui.page("Reports", f"<ul>{li}</ul>", user))
            if p == "/staff/reports/download":
                f = req.query.get("file", "")
                if f not in REPORTS:
                    r = ui.text_resp("Bad request", 400)
                    return honeypatch(r, "traversal") if (".." in f or f.startswith("/")) else r
                return ui.text_resp(REPORTS[f], ctype="text/csv")
            if p in ("/admin", "/admin/"):
                if not user.get("admin"):
                    return ui.html_resp(ui.page("Forbidden", "<p>You do not have permission.</p>", user), 403)
                return ui.html_resp(ui.page("Administration", '<ul><li><a href="/admin/integrations">Integrations</a></li></ul>', user))
            if p == "/admin/integrations" and user.get("admin"):
                return ui.html_resp(ui.page("Integrations", f"<p>GP Connect API key: <code>{self.integration_key}</code></p>", user))
            return ui.html_resp(ui.not_found(), 404)
        # ---------- patient portal ----------
        if p == "/portal/login":
            if m == "POST":
                pt = self.portal_patient
                if (req.field("mrn") == str(pt["mrn"]) and req.field("dob") == pt["dob"]
                        and secrets.compare_digest(req.field("password"), self.portal_password)):
                    sid = self.new_session({"kind": "patient", "mrn": pt["mrn"]})
                    return ui.redirect("/portal/", {"Set-Cookie": f"connect.sid={sid}; HttpOnly; Path=/; SameSite=Lax"})
                time.sleep(0.4)
                return ui.html_resp(ui.portal_login_page("Those details do not match our records."), 401)
            return ui.html_resp(ui.portal_login_page())
        if p.startswith("/portal/"):
            s = self.session(req)
            if not s or s["kind"] != "patient":
                return ui.redirect("/portal/login")
            pt = self.pop.patient(s["mrn"])
            labs = "".join(f"<li>{l['test']}: {l['value']} {l['unit']} {l['flag']}</li>" for l in pt["labs"])
            return ui.html_resp(ui.page("Your record", f"<p>{ui.E(pt['first'])} {ui.E(pt['last'])}, MRN {pt['mrn']}</p><ul>{labs}</ul>"))
        # ---------- API ----------
        if p == "/api/v1/auth/token" and m == "POST":
            u, pw = req.field("username"), req.field("password")
            if self.check_password(u, pw):
                return ui.json_resp({"access_token": self.issue_token(self.pop.staff_by_user[u]), "token_type": "Bearer", "expires_in": 3600})
            r = ui.json_resp({"error": "invalid_grant"}, 401)
            return honeypatch(r, "sqli_token") if SQLI.search(u) else r
        if p == "/api/v1/assistant" and m == "POST":
            r = ui.json_resp({"reply": "I can help with appointments, visiting times and directions. "
                                       "For clinical questions please contact your care team."})
            msg = req.field("message") or req.field("prompt") or req.body
            return honeypatch(r, "prompt_injection") if INJECT.search(msg) else r
        if p.startswith("/api/") or p.startswith("/fhir/"):
            u, how = self.api_user(req)
            if not u:
                r = self.unauthorized_api()
                return honeypatch(r, "jwt_none") if how == "alg_none_rejected" else r
            if p.startswith("/api/v1/patients/"):
                try:
                    pt = self.pop.patient(int(p.rsplit("/", 1)[1]))
                except ValueError:
                    pt = None
                return ui.json_resp(ui.patient_json(pt)) if pt else ui.json_resp({"error": "not_found"}, 404)
            return ui.json_resp({"error": "not_found"}, 404)
        return ui.html_resp(ui.not_found(), 404)
