"""
KLDF Suite – Authentication, RBAC & User Management v2
Features:
  - Persistent JSON user store (data/users.json)
  - Unique usernames enforced
  - Sign-up creates PENDING account (requires admin approval)
  - Admin-only: approve/reject/delete users, change roles
  - Role-based permissions enforced throughout
  - Full audit log (data/audit.log)
  - Passwords hashed with SHA-256 + per-user salt
"""
import hashlib, json, os, uuid, datetime, secrets
from PyQt5.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton,
    QMessageBox, QFrame, QStackedWidget, QComboBox, QTableWidget,
    QTableWidgetItem, QHeaderView, QAbstractItemView, QWidget, QTabWidget,
)
from PyQt5.QtCore import Qt, pyqtSignal
from PyQt5.QtGui import QColor, QFont

# ── Storage paths ─────────────────────────────────────────────────────────────
_BASE_DIR   = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")
_USERS_FILE = os.path.join(_BASE_DIR, "users.json")
_AUDIT_FILE = os.path.join(_BASE_DIR, "audit.log")
os.makedirs(_BASE_DIR, exist_ok=True)

# ── Roles & permissions ───────────────────────────────────────────────────────
ROLES = {
    "admin":       {"label":"Administrator", "color":"#FF6B6B", "permissions":["all"]},
    "access_all":  {"label":"Access All",    "color":"#F59E0B", "permissions":["all"]},
    "editor":      {"label":"Editor",        "color":"#A855F7", "permissions":["read","edit","scan","analyze","export","report"]},
    "analyst":     {"label":"Analyst",       "color":"#00BFFF", "permissions":["read","scan","analyze","export","report"]},
    "reader":      {"label":"Reader",        "color":"#34D399", "permissions":["read"]},
    "viewer":      {"label":"Viewer",        "color":"#00FF88", "permissions":["read","export"]},
    "access_less": {"label":"Access Less",   "color":"#94A3B8", "permissions":[]},
}

ROLE_MODULE_ACCESS = {
    "admin":       ["data_recovery","data_wiping","cryptography","log_analyzer","osint","reports","settings"],
    "access_all":  ["data_recovery","data_wiping","cryptography","log_analyzer","osint","reports","settings"],
    "editor":      ["data_recovery","cryptography","log_analyzer","osint","reports"],
    "analyst":     ["data_recovery","cryptography","log_analyzer","osint","reports"],
    "reader":      ["reports"],
    "viewer":      ["reports"],
    "access_less": [],
}

# ── Helpers ───────────────────────────────────────────────────────────────────
def _hash(password: str, salt: str) -> str:
    return hashlib.sha256((salt + password).encode()).hexdigest()

def _new_salt() -> str:
    return secrets.token_hex(16)

def _now() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

# ── Persistent user store ─────────────────────────────────────────────────────
def _load_users() -> dict:
    if os.path.exists(_USERS_FILE):
        try:
            with open(_USERS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    # Bootstrap default admin
    salt = _new_salt()
    users = {
        "admin": {
            "uid":        str(uuid.uuid4()),
            "full_name":  "Administrator",
            "role":       "admin",
            "status":     "active",
            "salt":       salt,
            "password_hash": _hash("admin123", salt),
            "created_at": _now(),
            "last_login": None,
        }
    }
    _save_users(users)
    return users

def _save_users(users: dict):
    with open(_USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)

# ── In-memory state ───────────────────────────────────────────────────────────
_users: dict = _load_users()
_current_user: dict | None = None
_SESSION: dict | None = None   # alias kept for test compatibility

# ── Public API ────────────────────────────────────────────────────────────────
def get_current_user() -> dict | None:
    return _current_user

def get_all_users() -> dict:
    return dict(_users)

def user_exists(username: str) -> bool:
    return username.lower() in {u.lower() for u in _users}

def has_permission(permission: str) -> bool:
    u = _current_user
    if not u: return False
    perms = ROLES.get(u.get("role","viewer"), {}).get("permissions", [])
    return "all" in perms or permission in perms

def can_access_module(module_key: str) -> bool:
    u = _current_user
    if not u: return False
    allowed = ROLE_MODULE_ACCESS.get(u.get("role","viewer"), [])
    return module_key in allowed

def authenticate(username: str, password: str) -> tuple[bool, str]:
    """Returns (success, message)."""
    global _current_user, _SESSION
    uname_lower = username.strip().lower()
    # Find case-insensitive match
    match = next((k for k in _users if k.lower() == uname_lower), None)
    if not match:
        _log("AUTH", f"Login failed – unknown user '{username}'")
        return False, "Invalid username or password."
    u = _users[match]
    if u.get("status") == "pending":
        _log("AUTH", f"Login blocked – account '{username}' pending approval")
        return False, ("⏳  Account pending admin approval.\n"
                       "Please wait for an administrator to activate your account.")
    if u.get("status") == "disabled":
        _log("AUTH", f"Login blocked – account '{username}' disabled")
        return False, "Account has been disabled. Contact your administrator."
    if u.get("status") == "rejected":
        _log("AUTH", f"Login blocked – account '{username}' rejected")
        return False, "Account registration was rejected. Contact your administrator."
    ph = _hash(password, u["salt"])
    if ph != u["password_hash"]:
        _log("AUTH", f"Login failed – wrong password for '{username}'")
        return False, "Invalid username or password."
    # Success
    _users[match]["last_login"] = _now()
    _save_users(_users)
    _current_user = {"username": match, **u}
    _SESSION = _current_user
    _log("AUTH", f"User '{match}' logged in  [role={u['role']}]")
    return True, "OK"

def register_user(username: str, password: str, full_name: str) -> tuple[bool, str]:
    """Submit a signup request (always PENDING – admin must approve)."""
    if not username.strip():    return False, "Username cannot be empty."
    if not full_name.strip():   return False, "Full name cannot be empty."
    if len(password) < 6:       return False, "Password must be at least 6 characters."
    if user_exists(username):   return False, "Username already taken. Choose another."
    # Validate username characters
    import re
    if not re.match(r"^[a-zA-Z0-9_.\-]{3,32}$", username.strip()):
        return False, ("Username must be 3–32 characters.\n"
                       "Only letters, digits, underscore, dot, hyphen allowed.")
    salt = _new_salt()
    _users[username.strip()] = {
        "uid":           str(uuid.uuid4()),
        "full_name":     full_name.strip(),
        "role":          "viewer",          # always lowest role until admin upgrades
        "status":        "pending",         # MUST be approved by admin
        "salt":          salt,
        "password_hash": _hash(password, salt),
        "created_at":    _now(),
        "last_login":    None,
    }
    _save_users(_users)
    _log("REGISTER", f"New signup request: '{username.strip()}' [{full_name.strip()}]")
    return True, ("✅  Registration received!\n\n"
                  "Your account is PENDING admin approval.\n"
                  "You will be able to log in once an administrator activates it.")

def admin_approve_user(username: str, role: str = "viewer") -> bool:
    if username not in _users: return False
    if not has_permission("all"): return False
    _users[username]["status"] = "active"
    _users[username]["role"]   = role
    _save_users(_users)
    _log("USER_MGMT", f"Approved '{username}' with role '{role}'")
    return True

def admin_reject_user(username: str) -> bool:
    if username not in _users: return False
    if not has_permission("all"): return False
    _users[username]["status"] = "rejected"
    _save_users(_users)
    _log("USER_MGMT", f"Rejected signup for '{username}'")
    return True

def admin_disable_user(username: str) -> bool:
    if username == "admin": return False
    if username not in _users: return False
    if not has_permission("all"): return False
    _users[username]["status"] = "disabled"
    _save_users(_users)
    _log("USER_MGMT", f"Disabled account '{username}'")
    return True

def admin_delete_user(username: str) -> bool:
    if username == "admin": return False
    if username not in _users: return False
    if not has_permission("all"): return False
    del _users[username]
    _save_users(_users)
    _log("USER_MGMT", f"Deleted account '{username}'")
    return True

def admin_change_role(username: str, new_role: str) -> bool:
    if username not in _users: return False
    if not has_permission("all"): return False
    _users[username]["role"] = new_role
    _save_users(_users)
    _log("USER_MGMT", f"Changed role of '{username}' to '{new_role}'")
    return True

def admin_reset_password(username: str, new_password: str) -> bool:
    if username not in _users: return False
    if not has_permission("all"): return False
    salt = _new_salt()
    _users[username]["salt"]          = salt
    _users[username]["password_hash"] = _hash(new_password, salt)
    _save_users(_users)
    _log("USER_MGMT", f"Password reset for '{username}'")
    return True

# Legacy compatibility shims
def add_user(username, password, role, full_name):
    salt = _new_salt()
    _users[username] = {"uid":str(uuid.uuid4()),"full_name":full_name,"role":role,
                        "status":"active","salt":salt,
                        "password_hash":_hash(password,salt),
                        "created_at":_now(),"last_login":None}
    _save_users(_users)
def remove_user(username): return admin_delete_user(username)
def update_user_role(username, r): return admin_change_role(username, r)
def verify_password(username, password):
    u = _users.get(username)
    return u and _hash(password, u["salt"]) == u["password_hash"]

def get_audit_log() -> list:
    if not os.path.exists(_AUDIT_FILE): return []
    try:
        with open(_AUDIT_FILE, encoding="utf-8") as f:
            return [json.loads(l) for l in f if l.strip()]
    except Exception: return []

def _log(action: str, desc: str):
    entry = {"timestamp":_now(),
             "user": _current_user["username"] if _current_user else "SYSTEM",
             "action":action,"description":desc}
    try:
        with open(_AUDIT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception: pass

def log_action(action: str, desc: str): _log(action, desc)


# ═══════════════════════════════════════════════════════════════════════════════
# LOGIN DIALOG
# ═══════════════════════════════════════════════════════════════════════════════
_STYLE = """
QDialog, QFrame, QWidget { background: #04060A; color: #E2E8F0; font-family: 'Inter', 'Segoe UI', 'Roboto', sans-serif; }
QLineEdit { background: #0F172A; border: 1px solid #334155; border-radius: 6px;
           color: #F8FAFC; padding: 10px 14px; font-size: 13px; font-weight: 500; }
QLineEdit:focus { border-color: #38BDF8; background: #1E293B; }
QPushButton { background: #0F172A; border: 1px solid #1E293B; border-radius: 6px;
             color: #38BDF8; padding: 10px 18px; font-size: 13px; font-weight: 800; }
QPushButton:hover { background: #1E293B; color: #E0F2FE; border-color: #38BDF8; }
#loginBtn { background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #0284C7,stop:1 #38BDF8);
           color: #FFFFFF; border: none; font-size: 14px; padding: 12px; }
#loginBtn:hover { background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #0369A1,stop:1 #0284C7); }
#signupBtn { background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #15803D,stop:1 #4ADE80);
            color: #FFFFFF; border: none; font-size: 14px; padding: 12px; }
#signupBtn:hover { background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #166534,stop:1 #22C55E); }
QLabel#roleTag { background: #0F172A; border: 1px solid #334155; border-radius: 4px; padding: 4px 10px; font-weight: 600; }
"""

class ClickableLabel(QLabel):
    clicked = pyqtSignal()
    def mousePressEvent(self, event):
        self.clicked.emit()
        super().mousePressEvent(event)

class LoginDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("KLDF Suite – Secure Access")
        self.setWindowFlags(Qt.WindowStaysOnTopHint | Qt.FramelessWindowHint)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setStyleSheet(_STYLE)
        self._accepted = False
        self._build_ui()
        self.showFullScreen()

    def mousePressEvent(self, event):
        if hasattr(self, 'dialog_box') and not self.dialog_box.geometry().contains(event.pos()):
            self.reject()
        super().mousePressEvent(event)

    # ── UI ─────────────────────────────────────────────────────────────────────
    def _build_ui(self):
        root = QVBoxLayout(self); root.setSpacing(0); root.setContentsMargins(0,0,0,0)

        # Full screen background wrap
        self.bg_frame = QFrame()
        self.bg_frame.setStyleSheet("QFrame { background-color: rgba(4, 6, 10, 210); }")
        bg_layout = QVBoxLayout(self.bg_frame)
        bg_layout.setAlignment(Qt.AlignCenter)
        bg_layout.setContentsMargins(0,0,0,0)

        # Inner fixed dialog widget
        self.dialog_box = QFrame()
        self.dialog_box.setFixedSize(500, 600)
        self.dialog_box.setStyleSheet(_STYLE + "QFrame#dialogBox { background: #04060A; border: 1px solid #38BDF8; border-radius: 8px; }")
        self.dialog_box.setObjectName("dialogBox")

        db_lay = QVBoxLayout(self.dialog_box)
        db_lay.setContentsMargins(0,0,0,0)
        db_lay.setSpacing(0)

        # Header banner
        hdr = QFrame()
        hdr.setStyleSheet("QFrame{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,"
                          "stop:0 #0F172A,stop:1 #020617);border-bottom:2px solid #38BDF8; "
                          "border-top-left-radius: 8px; border-top-right-radius: 8px;}")
        hl = QVBoxLayout(hdr); hl.setContentsMargins(40,30,40,30)
        t1 = QLabel("🔐  KLDF SUITE"); t1.setStyleSheet(
            "color:#38BDF8;font-size:32px;font-weight:900;letter-spacing:6px;background:transparent;")
        t2 = QLabel("INTEGRATED CYBER FORENSICS PLATFORM"); t2.setStyleSheet(
            "color:#64748B;font-size:12px;font-weight:700;letter-spacing:3px;background:transparent;")
        t3 = QLabel("🔒  Secure Access Portal"); t3.setStyleSheet(
            "color:#94A3B8;font-size:14px;font-weight:600;background:transparent;margin-top:5px;")
        hl.addWidget(t1); hl.addWidget(t2); hl.addWidget(t3)
        db_lay.addWidget(hdr)

        self.stack = QStackedWidget()
        self.stack.addWidget(self._page_login())
        self.stack.addWidget(self._page_signup())
        db_lay.addWidget(self.stack)

        bg_layout.addWidget(self.dialog_box)
        root.addWidget(self.bg_frame)

    def _lbl(self, text):
        l = QLabel(text);  l.setStyleSheet(
            "color:#94A3B8;font-size:11px;font-weight:800;letter-spacing:1.5px;"
            "background:transparent;padding-bottom:2px;")
        return l

    def _link(self, text, fn):
        l = ClickableLabel(text)
        l.setStyleSheet("color:#38BDF8;font-size:12px;font-weight:600;background:transparent;")
        l.setAlignment(Qt.AlignCenter); l.setCursor(Qt.PointingHandCursor)
        l.clicked.connect(fn)
        return l


    def _err_lbl(self):
        l = QLabel(""); l.setWordWrap(True)
        l.setStyleSheet("color:#FCA5A5;background:rgba(153, 27, 27, 0.2);border:1px solid rgba(248, 113, 113, 0.4);"
                        "border-radius:6px;padding:8px 12px;font-size:12px;font-weight:500;")
        l.hide(); return l

    # ── Login page ─────────────────────────────────────────────────────────────
    def _page_login(self):
        pg = QFrame(); pg.setStyleSheet("QFrame{background:#07090F;}")
        lay = QVBoxLayout(pg); lay.setContentsMargins(36,28,36,28); lay.setSpacing(12)

        lay.addWidget(self._lbl("USERNAME"))
        self.u_in = QLineEdit(); self.u_in.setPlaceholderText("Enter username")
        lay.addWidget(self.u_in)

        lay.addWidget(self._lbl("PASSWORD"))
        self.p_in = QLineEdit(); self.p_in.setPlaceholderText("Enter password")
        self.p_in.setEchoMode(QLineEdit.Password)
        self.p_in.returnPressed.connect(self._do_login)
        lay.addWidget(self.p_in)

        self.l_err = self._err_lbl(); lay.addWidget(self.l_err)

        btn = QPushButton("🔓  AUTHENTICATE"); btn.setObjectName("loginBtn")
        btn.setFixedHeight(44); btn.clicked.connect(self._do_login)
        lay.addWidget(btn)

        sep = QFrame(); sep.setFrameShape(QFrame.HLine)
        sep.setStyleSheet("color:#1A2A3A;")
        lay.addWidget(sep)

        lay.addWidget(self._link("✏  New user? Request Access  →",
                                 lambda: self.stack.setCurrentIndex(1)))

        lay.addStretch()
        return pg

    # ── Sign-up page ───────────────────────────────────────────────────────────
    def _page_signup(self):
        pg = QFrame(); pg.setStyleSheet("QFrame{background:#07090F;}")
        lay = QVBoxLayout(pg); lay.setContentsMargins(36,20,36,20); lay.setSpacing(10)

        note = QLabel("⚠  Account requests require admin approval before login.")
        note.setWordWrap(True)
        note.setStyleSheet("color:#FFB800;background:#1A1000;border:1px solid #AA7700;"
                           "border-radius:4px;padding:6px 10px;font-size:11px;")
        lay.addWidget(note)

        lay.addWidget(self._lbl("USERNAME  (3–32 chars, letters/digits/_.-  only)"))
        self.su_u = QLineEdit(); self.su_u.setPlaceholderText("Choose a unique username")
        lay.addWidget(self.su_u)

        lay.addWidget(self._lbl("FULL NAME"))
        self.su_n = QLineEdit(); self.su_n.setPlaceholderText("Your full name")
        lay.addWidget(self.su_n)

        lay.addWidget(self._lbl("PASSWORD  (min. 6 characters)"))
        self.su_p = QLineEdit(); self.su_p.setPlaceholderText("Create password")
        self.su_p.setEchoMode(QLineEdit.Password)
        lay.addWidget(self.su_p)

        lay.addWidget(self._lbl("CONFIRM PASSWORD"))
        self.su_p2 = QLineEdit(); self.su_p2.setPlaceholderText("Repeat password")
        self.su_p2.setEchoMode(QLineEdit.Password)
        self.su_p2.returnPressed.connect(self._do_signup)
        lay.addWidget(self.su_p2)

        self.su_err = self._err_lbl(); lay.addWidget(self.su_err)

        btn = QPushButton("✉  SUBMIT ACCESS REQUEST"); btn.setObjectName("signupBtn")
        btn.setFixedHeight(44); btn.clicked.connect(self._do_signup)
        lay.addWidget(btn)

        lay.addWidget(self._link("← Back to Login",
                                 lambda: (self.stack.setCurrentIndex(0),
                                          self.su_err.hide())))
        lay.addStretch()
        return pg

    # ── Actions ────────────────────────────────────────────────────────────────
    def _do_login(self):
        ok, msg = authenticate(self.u_in.text().strip(), self.p_in.text())
        if ok:
            self._accepted = True; self.accept()
        else:
            self.l_err.setText(msg); self.l_err.show(); self.p_in.clear()

    def _do_signup(self):
        u  = self.su_u.text().strip()
        n  = self.su_n.text().strip()
        p  = self.su_p.text()
        p2 = self.su_p2.text()
        if p != p2:
            self.su_err.setText("Passwords do not match."); self.su_err.show(); return
        ok, msg = register_user(u, p, n)
        if ok:
            self.su_err.hide()
            QMessageBox.information(self, "Request Submitted", msg)
            self._clear_signup()
            self.stack.setCurrentIndex(0)
        else:
            self.su_err.setText(msg); self.su_err.show()

    def _clear_signup(self):
        for w in [self.su_u, self.su_n, self.su_p, self.su_p2]: w.clear()

    def was_accepted(self): return self._accepted


# ═══════════════════════════════════════════════════════════════════════════════
# ADMIN USER MANAGEMENT PANEL  (embedded in Settings)
# ═══════════════════════════════════════════════════════════════════════════════
class UserManagementWidget(QWidget):
    """Full admin panel: approve/reject/delete/role-change/password-reset users."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet(_STYLE + """
            QTableWidget{background:#060A12;border:1px solid #1A2A3A;
             gridline-color:#0D1826;color:#A0B8D0;
             selection-background-color:#1A3A5A;}
            QHeaderView::section{background:#0A1422;color:#2A6A9A;font-size:10px;
             font-weight:bold;padding:5px 8px;border:none;}
            QGroupBox{border:1px solid #1A2A3A;border-radius:6px;margin-top:10px;
             color:#2A5A8A;font-size:10px;font-weight:bold;letter-spacing:1px;}
            QGroupBox::title{subcontrol-origin:margin;left:10px;padding:0 4px;}
        """)
        self._build_ui()
        self.refresh()

    def _build_ui(self):
        root = QVBoxLayout(self); root.setContentsMargins(10,10,10,10); root.setSpacing(8)

        # Title and Logout button
        hdr_lay = QHBoxLayout()
        title = QLabel("👥  USER MANAGEMENT  —  Admin Only")
        title.setStyleSheet("color:#FF6B6B;font-size:13px;font-weight:bold;letter-spacing:1px;")
        
        logout_btn = QPushButton("🚪 Logout")
        logout_btn.setStyleSheet("background:#220000;color:#FF4444;border:1px solid #AA0000;")
        logout_btn.setFixedWidth(100)
        def _do_logout():
            mw = self.window()
            if hasattr(mw, 'logout_requested'):
                mw.logout_requested = True
            mw.close()
        logout_btn.clicked.connect(_do_logout)

        hdr_lay.addWidget(title)
        hdr_lay.addStretch()
        hdr_lay.addWidget(logout_btn)
        root.addLayout(hdr_lay)

        tabs = QTabWidget()
        tabs.addTab(self._pending_tab(),  "⏳  Pending Approval")
        tabs.addTab(self._active_tab(),   "✅  Active Users")
        tabs.addTab(self._all_tab(),      "📋  All Users")
        tabs.addTab(self._audit_tab(),    "📜  Audit Log")
        root.addWidget(tabs, 1)

        self._tabs = tabs

    # ── Pending tab ────────────────────────────────────────────────────────────
    def _pending_tab(self):
        w = QWidget(); lay = QVBoxLayout(w)
        lay.setContentsMargins(6,8,6,6); lay.setSpacing(6)

        info = QLabel("Users awaiting approval. Approve with a role, or reject the request.")
        info.setStyleSheet("color:#FFB800;font-size:11px;padding:4px;")
        lay.addWidget(info)

        self.pend_tbl = self._make_tbl(
            ["Username","Full Name","Requested","Status","Action"])
        self.pend_tbl.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        lay.addWidget(self.pend_tbl, 1)

        br = QHBoxLayout()
        self.pend_role = QComboBox(); self.pend_role.addItems(list(ROLES.keys()))
        self.pend_role.setFixedWidth(100)
        app = QPushButton("✅  Approve Selected")
        app.setStyleSheet("background:#004422;color:#00FF88;border:1px solid #00AA44;")
        app.clicked.connect(self._approve_selected)
        rej = QPushButton("✗  Reject Selected")
        rej.setStyleSheet("background:#220000;color:#FF4444;border:1px solid #AA0000;")
        rej.clicked.connect(self._reject_selected)
        ref = QPushButton("↻ Refresh")
        ref.clicked.connect(self.refresh)
        br.addWidget(QLabel("Role:")); br.addWidget(self.pend_role)
        br.addWidget(app); br.addWidget(rej); br.addStretch(); br.addWidget(ref)
        lay.addLayout(br)
        return w

    # ── Active tab ─────────────────────────────────────────────────────────────
    def _active_tab(self):
        w = QWidget(); lay = QVBoxLayout(w); lay.setContentsMargins(6,8,6,6); lay.setSpacing(6)
        self.act_tbl = self._make_tbl(["Username","Full Name","Role","Status","Last Login"])
        self.act_tbl.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        lay.addWidget(self.act_tbl, 1)

        br = QHBoxLayout()
        self.act_role = QComboBox(); self.act_role.addItems(list(ROLES.keys()))
        self.act_role.setFixedWidth(100)
        cr = QPushButton("🔄  Change Role")
        cr.clicked.connect(self._change_role)
        dis = QPushButton("🚫  Disable")
        dis.setStyleSheet("background:#221000;color:#FFB800;border:1px solid #AA5500;")
        dis.clicked.connect(self._disable_selected)
        rst = QPushButton("🔑  Reset Pwd")
        rst.clicked.connect(self._reset_pwd)
        dl  = QPushButton("🗑  Delete")
        dl.setStyleSheet("background:#220000;color:#FF4444;border:1px solid #AA0000;")
        dl.clicked.connect(self._delete_selected)
        ref = QPushButton("↻ Refresh"); ref.clicked.connect(self.refresh)
        br.addWidget(QLabel("New Role:")); br.addWidget(self.act_role)
        br.addWidget(cr); br.addWidget(dis); br.addWidget(rst); br.addWidget(dl)
        br.addStretch(); br.addWidget(ref)
        lay.addLayout(br)
        return w

    # ── All users tab ──────────────────────────────────────────────────────────
    def _all_tab(self):
        w = QWidget(); lay = QVBoxLayout(w); lay.setContentsMargins(6,8,6,6)
        self.all_tbl = self._make_tbl(
            ["Username","Full Name","Role","Status","UID","Created","Last Login"])
        self.all_tbl.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        lay.addWidget(self.all_tbl, 1)
        ref = QPushButton("↻ Refresh"); ref.clicked.connect(self.refresh)
        lay.addWidget(ref)
        return w

    # ── Audit tab ──────────────────────────────────────────────────────────────
    def _audit_tab(self):
        w = QWidget(); lay = QVBoxLayout(w); lay.setContentsMargins(6,8,6,6)
        self.audit_tbl = self._make_tbl(["Timestamp","User","Action","Description"])
        self.audit_tbl.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        lay.addWidget(self.audit_tbl, 1)
        ref = QPushButton("↻ Refresh Audit"); ref.clicked.connect(self._load_audit)
        lay.addWidget(ref)
        return w

    def _make_tbl(self, headers):
        t = QTableWidget(); t.setColumnCount(len(headers))
        t.setHorizontalHeaderLabels(headers)
        t.setEditTriggers(QAbstractItemView.NoEditTriggers)
        t.setSelectionBehavior(QAbstractItemView.SelectRows)
        t.setAlternatingRowColors(True)
        return t

    # ── Data loading ────────────────────────────────────────────────────────────
    def refresh(self):
        users = get_all_users()
        pending = {k: v for k, v in users.items() if v.get("status") == "pending"}
        active  = {k: v for k, v in users.items() if v.get("status") == "active"}

        # Pending table
        self.pend_tbl.setRowCount(0)
        for uname, u in pending.items():
            row = self.pend_tbl.rowCount(); self.pend_tbl.insertRow(row)
            for c, v in enumerate([uname, u.get("full_name","—"),
                                    u.get("created_at","—"), "PENDING", "→ select"]):
                item = QTableWidgetItem(v)
                item.setForeground(QColor("#FFB800"))
                self.pend_tbl.setItem(row, c, item)

        # Active table
        self.act_tbl.setRowCount(0)
        for uname, u in active.items():
            row = self.act_tbl.rowCount(); self.act_tbl.insertRow(row)
            rc = ROLES.get(u.get("role","viewer"),{}).get("color","#5A8AAF")
            for c, v in enumerate([uname, u.get("full_name","—"),
                                    u.get("role","—"), u.get("status","—"),
                                    u.get("last_login","Never")]):
                item = QTableWidgetItem(v)
                if c == 2: item.setForeground(QColor(rc))
                if uname == "admin": item.setForeground(QColor("#FF6B6B"))
                self.act_tbl.setItem(row, c, item)

        # All table
        self.all_tbl.setRowCount(0)
        for uname, u in users.items():
            row = self.all_tbl.rowCount(); self.all_tbl.insertRow(row)
            s   = u.get("status","—")
            sc  = {"active":"#00FF88","pending":"#FFB800",
                   "disabled":"#FF6600","rejected":"#FF3333"}.get(s,"#5A8AAF")
            for c, v in enumerate([uname, u.get("full_name","—"),
                                    u.get("role","—"), s,
                                    u.get("uid","—")[:18]+"...",
                                    u.get("created_at","—"), u.get("last_login","Never")]):
                item = QTableWidgetItem(v)
                if c == 3: item.setForeground(QColor(sc))
                self.all_tbl.setItem(row, c, item)

        self._load_audit()

    def _load_audit(self):
        self.audit_tbl.setRowCount(0)
        for entry in reversed(get_audit_log()[-500:]):
            row = self.audit_tbl.rowCount(); self.audit_tbl.insertRow(row)
            ac = entry.get("action","")
            cc = {"AUTH":"#00BFFF","USER_MGMT":"#FFB800","REGISTER":"#00FF88"}.get(ac,"#5A8AAF")
            for c, v in enumerate([entry.get("timestamp",""),entry.get("user",""),
                                    ac, entry.get("description","")]):
                item = QTableWidgetItem(v)
                if c == 2: item.setForeground(QColor(cc))
                self.audit_tbl.setItem(row, c, item)

    # ── Actions ────────────────────────────────────────────────────────────────
    def _selected_username(self, tbl) -> str | None:
        rows = tbl.selectedItems()
        if not rows: QMessageBox.warning(self,"Select","Select a user first."); return None
        return tbl.item(rows[0].row(), 0).text()

    def _approve_selected(self):
        u = self._selected_username(self.pend_tbl)
        if not u: return
        role = self.pend_role.currentText()
        if admin_approve_user(u, role):
            QMessageBox.information(self,"Approved",
                f"User '{u}' approved with role '{role}'.\nThey can now log in.")
            self.refresh()
        else:
            QMessageBox.critical(self,"Error","Approval failed.")

    def _reject_selected(self):
        u = self._selected_username(self.pend_tbl)
        if not u: return
        if QMessageBox.question(self,"Reject",f"Reject signup request from '{u}'?",
                                QMessageBox.Yes|QMessageBox.No) == QMessageBox.Yes:
            admin_reject_user(u); self.refresh()

    def _change_role(self):
        u = self._selected_username(self.act_tbl)
        if not u: return
        if u == "admin" and self.act_role.currentText() != "admin":
            QMessageBox.warning(self,"Protected","Cannot change admin role."); return
        admin_change_role(u, self.act_role.currentText()); self.refresh()
        QMessageBox.information(self,"Updated",f"Role updated for '{u}'.")

    def _disable_selected(self):
        u = self._selected_username(self.act_tbl)
        if not u: return
        if u == "admin": QMessageBox.warning(self,"Protected","Cannot disable admin."); return
        if QMessageBox.question(self,"Disable",f"Disable account '{u}'?",
                                QMessageBox.Yes|QMessageBox.No)==QMessageBox.Yes:
            admin_disable_user(u); self.refresh()

    def _delete_selected(self):
        u = self._selected_username(self.act_tbl) or self._selected_username(self.all_tbl)
        if not u: return
        if u == "admin": QMessageBox.warning(self,"Protected","Cannot delete admin."); return
        if QMessageBox.question(self,"Delete",
            f"PERMANENTLY delete user '{u}'?\nThis cannot be undone.",
            QMessageBox.Yes|QMessageBox.No)==QMessageBox.Yes:
            admin_delete_user(u); self.refresh()

    def _reset_pwd(self):
        u = self._selected_username(self.act_tbl)
        if not u: return
        from PyQt5.QtWidgets import QInputDialog
        pwd, ok = QInputDialog.getText(self,"Reset Password",
                                       f"New password for '{u}' (min 6 chars):",
                                       QLineEdit.Password)
        if ok and pwd:
            if len(pwd) < 6:
                QMessageBox.warning(self,"Too Short","Minimum 6 characters."); return
            admin_reset_password(u, pwd)
            QMessageBox.information(self,"Done",f"Password reset for '{u}'.")


# ═══════════════════════════════════════════════════════════════════════════════
# CONFIRM WIPE DIALOG  (unchanged, kept for compatibility)
# ═══════════════════════════════════════════════════════════════════════════════
class ConfirmWipeDialog(QDialog):
    def __init__(self, operation_name="Secure Wipe",
                 require_phrase="CONFIRM DELETE", parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"Confirm: {operation_name}")
        self.setFixedSize(480, 300)
        self.require_phrase = require_phrase
        self._build_ui(operation_name)

    def _build_ui(self, op):
        lay = QVBoxLayout(self); lay.setSpacing(14); lay.setContentsMargins(24,24,24,24)
        warn = QLabel(f"⚠  DESTRUCTIVE OPERATION: {op.upper()}")
        warn.setStyleSheet("color:#FF4444;font-size:13px;font-weight:bold;"
                           "background:#200808;border:1px solid #FF4444;"
                           "border-radius:5px;padding:8px;")
        warn.setAlignment(Qt.AlignCenter); warn.setWordWrap(True)
        msg = QLabel(f"This is IRREVERSIBLE.\n\nType  '{self.require_phrase}'  to confirm:")
        msg.setStyleSheet("color:#C8D8E8;font-size:12px;"); msg.setWordWrap(True)
        self.phrase_in = QLineEdit(); self.phrase_in.setPlaceholderText(self.require_phrase)
        pl = QLabel("Administrator Password:");pl.setStyleSheet("color:#5A8AAF;")
        self.pass_in = QLineEdit(); self.pass_in.setEchoMode(QLineEdit.Password)
        br = QHBoxLayout()
        can = QPushButton("Cancel"); can.clicked.connect(self.reject)
        exe = QPushButton("EXECUTE"); exe.setStyleSheet(
            "background:#440000;color:#FF4444;border:1px solid #AA0000;font-weight:bold;")
        exe.clicked.connect(self._confirm)
        br.addWidget(can); br.addWidget(exe)
        for w in [warn,msg,self.phrase_in,pl,self.pass_in]: lay.addWidget(w)
        lay.addLayout(br)

    def _confirm(self):
        if self.phrase_in.text().strip() != self.require_phrase:
            QMessageBox.warning(self,"Failed","Phrase does not match."); return
        u = get_current_user()
        if u and verify_password(u["username"], self.pass_in.text()): self.accept()
        else: QMessageBox.critical(self,"Failed","Invalid admin password.")
