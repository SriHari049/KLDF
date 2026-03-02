"""Auth system full test suite."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from PyQt5.QtWidgets import QApplication
app = QApplication(sys.argv)

import core.auth as auth

PASS, FAIL = [], []

def ok(n):  PASS.append(n); print(f"  [PASS] {n}")
def bad(n, e): FAIL.append((n, e)); print(f"  [FAIL] {n}: {e}")

def chk(name, cond, msg=""):
    try:
        if cond: ok(name)
        else:    bad(name, msg or "Condition False")
    except Exception as e:
        bad(name, str(e))

print("\n" + "="*55)
print("  AUTH SYSTEM TESTS")
print("="*55)

# ── 1. Default admin ──────────────────────────────────────────────────────────
u_admin = auth._users.get("admin")
chk("default admin exists",      u_admin is not None)
chk("default admin is active",   u_admin and u_admin.get("status") == "active")
chk("default admin role",        u_admin and u_admin.get("role") == "admin")
chk("default admin has salt",    u_admin and u_admin.get("salt"))
chk("default admin has uid",     u_admin and u_admin.get("uid"))

# ── 2. Authentication ─────────────────────────────────────────────────────────
ok_res, ok_msg = auth.authenticate("admin", "admin123")
chk("login correct creds",       ok_res, ok_msg)

auth._current_user = None
fail_res, fail_msg = auth.authenticate("admin", "wrongpassword")
chk("login wrong password",      not fail_res)
chk("login wrong msg",           "Invalid" in fail_msg)

# login with nonexistent user
fail2_res, fail2_msg = auth.authenticate("nobody999", "pass")
chk("login nonexistent user",    not fail2_res)

# restore admin session
auth.authenticate("admin", "admin123")

# ── 3. Registration ───────────────────────────────────────────────────────────
r1_ok, r1_msg = auth.register_user("testuser99", "Password123", "Test User Full")
chk("register new user ok",      r1_ok, r1_msg)

# Duplicate username
r2_ok, r2_msg = auth.register_user("testuser99", "Password123", "Another")
chk("duplicate username rejected", not r2_ok)
chk("duplicate msg clear",         "taken" in r2_msg.lower() or "already" in r2_msg.lower())

# Case-insensitive duplicate check
r3_ok, _ = auth.register_user("TESTUSER99", "Password123", "CaseTest")
chk("case-insensitive dupe",     not r3_ok)

# Weak password (<6 chars)
r4_ok, r4_m = auth.register_user("newuserx", "abc", "Short Pwd")
chk("weak password rejected",    not r4_ok)

# Invalid username characters
r5_ok, _ = auth.register_user("bad user!", "Password123", "BadName")
chk("invalid username chars",    not r5_ok)

# Short username (<3 chars)
r6_ok, _ = auth.register_user("ab", "Password123", "Too Short")
chk("username too short",        not r6_ok)

# ── 4. Pending approval ───────────────────────────────────────────────────────
pend = auth._users.get("testuser99")
chk("new user is pending",       pend and pend.get("status") == "pending")
chk("new user default role viewer", pend and pend.get("role") == "viewer")

# Pending user cannot log in
lp_ok, lp_msg = auth.authenticate("testuser99", "Password123")
chk("pending user blocked",      not lp_ok)
chk("pending msg mentions admin", "pending" in lp_msg.lower() or "approval" in lp_msg.lower())

# ── 5. Admin approval ─────────────────────────────────────────────────────────
auth.authenticate("admin", "admin123")  # ensure admin session
app_ok = auth.admin_approve_user("testuser99", "analyst")
chk("admin approve ok",          app_ok)
chk("approved status = active",  auth._users.get("testuser99", {}).get("status") == "active")
chk("approved role = analyst",   auth._users.get("testuser99", {}).get("role") == "analyst")

# Now login works
lp2_ok, _ = auth.authenticate("testuser99", "Password123")
chk("approved user can login",   lp2_ok)

# ── 6. RBAC permissions ───────────────────────────────────────────────────────
auth.authenticate("testuser99", "Password123")
chk("analyst can access osint",       auth.can_access_module("osint"))
chk("analyst can access log_analyzer",auth.can_access_module("log_analyzer"))
chk("analyst cannot access wiping",   not auth.can_access_module("data_wiping"))
chk("analyst has analyze perm",       auth.has_permission("analyze"))
chk("analyst no 'all' perm",          not auth.has_permission("all"))

auth.authenticate("admin", "admin123")
chk("admin has all perm",             auth.has_permission("all"))
chk("admin can access wiping",        auth.can_access_module("data_wiping"))
chk("admin can access settings",      auth.can_access_module("settings"))

# ── 7. Role change ────────────────────────────────────────────────────────────
auth.authenticate("admin", "admin123")
rc_ok = auth.admin_change_role("testuser99", "viewer")
chk("change role ok",            rc_ok)
chk("role changed to viewer",    auth._users.get("testuser99", {}).get("role") == "viewer")

# Viewer cannot access OSINT anymore
auth.authenticate("testuser99", "Password123")
chk("viewer blocked from osint", not auth.can_access_module("osint"))

# ── 8. Disable user ───────────────────────────────────────────────────────────
auth.authenticate("admin", "admin123")
dis_ok = auth.admin_disable_user("testuser99")
chk("disable user ok",           dis_ok)
chk("status = disabled",         auth._users.get("testuser99", {}).get("status") == "disabled")
ld_ok, ld_msg = auth.authenticate("testuser99", "Password123")
chk("disabled user blocked",     not ld_ok)
chk("disabled msg correct",      "disabled" in ld_msg.lower())

# ── 9. Delete user ────────────────────────────────────────────────────────────
auth.authenticate("admin", "admin123")
del_ok = auth.admin_delete_user("testuser99")
chk("delete user ok",            del_ok)
chk("user no longer exists",     "testuser99" not in auth._users)

# Admin self-protection
del2_ok = auth.admin_delete_user("admin")
chk("admin cannot be deleted",   not del2_ok)

# ── 10. Password reset ────────────────────────────────────────────────────────
# Create user, approve
auth.register_user("pwdtest_u", "OrigPwd1", "PwdTest User")
auth.admin_approve_user("pwdtest_u", "viewer")
pr_ok = auth.admin_reset_password("pwdtest_u", "NewSecurePwd!")
chk("password reset ok",         pr_ok)
ln_ok, _ = auth.authenticate("pwdtest_u", "NewSecurePwd!")
chk("new password works",        ln_ok)
lo_ok, _ = auth.authenticate("pwdtest_u", "OrigPwd1")
chk("old password rejected",     not lo_ok)
auth.authenticate("admin", "admin123")
auth.admin_delete_user("pwdtest_u")

# ── 11. Reject user ───────────────────────────────────────────────────────────
auth.register_user("rejuser_t", "Passw0rd!", "Rejected User")
rej_ok = auth.admin_reject_user("rejuser_t")
chk("reject user ok",            rej_ok)
chk("status = rejected",         auth._users.get("rejuser_t", {}).get("status") == "rejected")
lrej_ok, lrej_m = auth.authenticate("rejuser_t", "Passw0rd!")
chk("rejected user blocked",     not lrej_ok)
chk("rejected msg correct",      "rejected" in lrej_m.lower())
auth.admin_delete_user("rejuser_t")

# ── 12. Audit log ─────────────────────────────────────────────────────────────
log = auth.get_audit_log()
chk("audit log has entries",     len(log) > 0)
chk("audit entries have action", log[-1].get("action"))
chk("audit entries have user",   log[-1].get("user"))

# ── 13. Widget builds ─────────────────────────────────────────────────────────
auth._current_user = {"username":"admin","role":"admin","full_name":"Admin",
                       "uid":"test-uid","status":"active","salt":"x",
                       "password_hash":"x","created_at":"now","last_login":None}
from modules.settings.widget import SettingsWidget
sw = SettingsWidget()
chk("SettingsWidget builds",     True)
chk("admin sees UserMgmtWidget", hasattr(sw, "_user_mgmt"))

from core.auth import LoginDialog
ld = LoginDialog()
chk("LoginDialog builds",        True)
chk("LoginDialog has stack",     hasattr(ld, "stack"))
chk("LoginDialog 2 pages",       ld.stack.count() == 2)

# ── RESULTS ───────────────────────────────────────────────────────────────────
print("\n" + "="*55)
print(f"  AUTH RESULTS: {len(PASS)} PASSED  |  {len(FAIL)} FAILED")
print("="*55)
if FAIL:
    print("\n  FAILURES:")
    for n, e in FAIL:
        print(f"    [X] {n}: {e}")
else:
    print("\n  ALL AUTH TESTS PASSED")
sys.exit(0 if not FAIL else 1)
