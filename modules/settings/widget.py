"""
KLDF Suite – Module 7: Settings
Role-based access control, audit log viewer, theme switcher, user management
"""
import datetime
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox,
    QTabWidget, QTableWidget, QTableWidgetItem, QGroupBox, QLineEdit,
    QMessageBox, QHeaderView, QAbstractItemView, QFormLayout, QFrame,
    QDialog, QDialogButtonBox
)
from PyQt5.QtCore import Qt, pyqtSignal
from PyQt5.QtGui import QColor

import core.auth as auth
from core.auth import log_action, get_current_user, ROLES, UserManagementWidget


class AddUserDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Add New User")
        self.setFixedSize(380, 280)
        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.setContentsMargins(20, 20, 20, 20)

        form = QFormLayout()
        self.username_input = QLineEdit()
        self.username_input.setPlaceholderText("username")
        self.fullname_input = QLineEdit()
        self.fullname_input.setPlaceholderText("Full Name")
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.setPlaceholderText("Password")
        self.role_combo = QComboBox()
        self.role_combo.addItems(list(ROLES.keys()))

        form.addRow("Username:", self.username_input)
        form.addRow("Full Name:", self.fullname_input)
        form.addRow("Password:", self.password_input)
        form.addRow("Role:", self.role_combo)
        layout.addLayout(form)

        btns = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        btns.accepted.connect(self.accept)
        btns.rejected.connect(self.reject)
        layout.addWidget(btns)

    def get_values(self):
        return {
            "username":  self.username_input.text().strip(),
            "full_name": self.fullname_input.text().strip(),
            "password":  self.password_input.text(),
            "role":      self.role_combo.currentText(),
        }


class SettingsWidget(QWidget):
    theme_changed = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 12, 16, 12)
        root.setSpacing(10)
        
        self.setStyleSheet("""
            QGroupBox {
                border: 1px solid #1E293B;
                border-radius: 8px;
                margin-top: 14px;
                padding-top: 14px;
                font-size: 13px;
                font-weight: 800;
                color: #38BDF8;
                background-color: rgba(15, 23, 42, 0.3);
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 12px; top: 0px;
                padding: 0 6px;
                letter-spacing: 1px;
            }
            QLabel {
                font-size: 13px;
                color: #E2E8F0;
                font-weight: 500;
            }
            QPushButton {
                background-color: #0F172A;
                border: 1px solid #1E293B;
                border-radius: 6px;
                color: #38BDF8;
                font-size: 13px;
                font-weight: 700;
                padding: 8px 16px;
            }
            QPushButton:hover {
                background-color: #1E293B;
                border-color: #38BDF8;
                color: #E0F2FE;
            }
            QLineEdit, QComboBox {
                background-color: #0F172A;
                color: #E2E8F0;
                border: 1px solid #334155;
                font-size: 13px;
                font-weight: 500;
                padding: 8px 12px;
                border-radius: 6px;
            }
            QLineEdit:focus, QComboBox:focus {
                border-color: #38BDF8;
                background-color: #1E293B;
            }
            QTableWidget {
                background-color: #04060A;
                border: 1px solid #1E293B;
                font-size: 13px;
                border-radius: 6px;
            }
            QTableWidget::item {
                padding: 10px 12px;
                border-bottom: 1px solid #1E293B;
            }
            QTableWidget::item:selected {
                background-color: rgba(2, 132, 199, 0.2);
                color: #38BDF8;
            }
            QHeaderView::section {
                background-color: #0F172A;
                color: #94A3B8;
                font-size: 11px;
                font-weight: 800;
                padding: 10px 12px;
                border: none;
                border-bottom: 1px solid #1E293B;
                border-right: 1px solid #1E293B;
                text-transform: uppercase;
            }
        """)

        tabs = QTabWidget()

        # ── Tab 1: General ─────────────────────────────────────────────────
        general_tab = self._build_general_tab()
        tabs.addTab(general_tab, "⚙️  General")

        # ── Tab 2: Users & RBAC ───────────────────────────────────────────
        users_tab = self._build_users_tab()
        tabs.addTab(users_tab, "👥  Users & RBAC")

        # ── Tab 3: Audit Log ──────────────────────────────────────────────
        audit_tab = self._build_audit_tab()
        tabs.addTab(audit_tab, "📋  Audit Log")

        # ── Tab 4: Themes ─────────────────────────────────────────────────
        themes_tab = self._build_themes_tab()
        tabs.addTab(themes_tab, "🎨  Themes")

        # ── Tab 5: About ──────────────────────────────────────────────────
        about_tab = self._build_about_tab()
        tabs.addTab(about_tab, "ℹ️  About")

        root.addWidget(tabs)

    # ── General tab ───────────────────────────────────────────────────────
    def _build_general_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        user = get_current_user()
        role_info = ROLES.get(user["role"], {}) if user else {}
        color = role_info.get("color", "#38BDF8")

        session_group = QGroupBox("Current Session")
        sg = QFormLayout(session_group)
        sg.addRow("Username:", QLabel(user["username"] if user else "—"))
        sg.addRow("Full Name:", QLabel(user["full_name"] if user else "—"))
        role_lbl = QLabel(role_info.get("label","—"))
        role_lbl.setStyleSheet(f"color:{color}; font-weight:bold;")
        sg.addRow("Role:", role_lbl)
        sg.addRow("Login Time:", QLabel(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        layout.addWidget(session_group)

        # Change password
        chpwd_group = QGroupBox("Change Password")
        cp = QFormLayout(chpwd_group)
        self.old_pass = QLineEdit(); self.old_pass.setEchoMode(QLineEdit.Password)
        self.new_pass = QLineEdit(); self.new_pass.setEchoMode(QLineEdit.Password)
        self.conf_pass = QLineEdit(); self.conf_pass.setEchoMode(QLineEdit.Password)
        cp.addRow("Current Password:", self.old_pass)
        cp.addRow("New Password:", self.new_pass)
        cp.addRow("Confirm New:", self.conf_pass)

        chg_btn = QPushButton("Change Password")
        chg_btn.clicked.connect(self._change_password)
        layout.addWidget(chpwd_group)
        layout.addWidget(chg_btn)
        layout.addStretch()
        return tab

    # ── Users tab (replaced by full UserManagementWidget) ─────────────────
    def _build_users_tab(self):
        user = get_current_user()
        if user and user.get("role") == "admin":
            # Full admin panel
            self._user_mgmt = UserManagementWidget(self)
            return self._user_mgmt
        else:
            # Non-admins: show read-only info
            tab = QWidget(); lay = QVBoxLayout(tab)
            lay.setContentsMargins(20,20,20,20); lay.setSpacing(12)
            info = QLabel("🔒  User management is restricted to Administrators.")
            info.setStyleSheet("color:#FBBF24;font-size:12px;padding:12px;font-weight:600;"
                               "background:rgba(180, 83, 9, 0.1);border:1px solid #B45309;border-radius:4px;")
            info.setWordWrap(True)
            lay.addWidget(info)
            u = user or {}
            rc = ROLES.get(u.get("role",""),{}).get("color","#94A3B8")
            rl = QLabel(f"Your role:  {ROLES.get(u.get('role',''),{}).get('label','—')}"
                        f"  |  UID: {u.get('uid','—')[:18]}...")
            rl.setStyleSheet(f"color:{rc};font-size:12px;font-weight:700;")
            lay.addWidget(rl)
            access_lbl = QLabel(
                "Module access for your role:\n  "
                + "\n  ".join(auth.ROLE_MODULE_ACCESS.get(u.get("role","viewer"),[])) )
            access_lbl.setStyleSheet("color:#64748B;font-size:12px;font-weight:500;line-height:1.5;")
            lay.addWidget(access_lbl)
            lay.addStretch()
            return tab

    def _build_audit_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        btn_row = QHBoxLayout()
        refresh_btn = QPushButton("↻  Refresh")
        refresh_btn.clicked.connect(self._refresh_audit)
        export_btn = QPushButton("📤  Export Log")
        export_btn.clicked.connect(self._export_audit)
        self.audit_count = QLabel("")
        self.audit_count.setStyleSheet("color:#64748B; font-size:12px; font-weight: 500;")
        btn_row.addWidget(self.audit_count)
        btn_row.addStretch()
        btn_row.addWidget(refresh_btn)
        btn_row.addWidget(export_btn)
        layout.addLayout(btn_row)

        self.audit_table = QTableWidget()
        self.audit_table.setColumnCount(4)
        self.audit_table.setHorizontalHeaderLabels(["Timestamp", "User", "Action Type", "Description"])
        self.audit_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.audit_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.audit_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.audit_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.audit_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.audit_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        layout.addWidget(self.audit_table)

        self._refresh_audit()
        return tab

    def _build_themes_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        info = QLabel("Select a UI theme. Changes apply instantly to the entire application.")
        info.setStyleSheet("color:#64748B; font-size:12px; font-weight: 500;")
        layout.addWidget(info)

        theme_group = QGroupBox("Available Themes")
        tl = QVBoxLayout(theme_group)

        from core.theme import THEMES
        for name, _ in THEMES.items():
            row = QHBoxLayout()
            preview = QFrame()
            preview.setFixedSize(24, 24)
            color_map = {"Dark Forensic": "#38BDF8", "Cyber Blue": "#3B82F6", "High Contrast": "#EAB308"}
            c = color_map.get(name, "#38BDF8")
            preview.setStyleSheet(f"background:{c}; border-radius:4px;")
            lbl = QLabel(name)
            lbl.setStyleSheet("font-size:13px; color:#E2E8F0; font-weight: 500;")
            btn = QPushButton("Apply")
            btn.setFixedWidth(80)
            cur_name = name  # capture for lambda
            btn.clicked.connect(lambda _, n=cur_name: self._apply_theme(n))
            row.addWidget(preview)
            row.addWidget(lbl)
            row.addStretch()
            row.addWidget(btn)
            tl.addLayout(row)

        layout.addWidget(theme_group)
        layout.addStretch()
        return tab

    def _build_about_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(30, 30, 30, 30)
        layout.setAlignment(Qt.AlignTop)
        layout.setSpacing(12)

        title = QLabel("KLDF SUITE")
        title.setStyleSheet("color:#38BDF8; font-size:32px; font-weight:800; letter-spacing:6px;")
        sub = QLabel("Integrated Cyber Forensics & Security Platform")
        sub.setStyleSheet("color:#94A3B8; font-size:14px; font-weight:500;")
        version = QLabel("Version 1.0.0  –  Build 2026.02")
        version.setStyleSheet("color:#64748B; font-size:12px; font-weight:600;")

        sep = QFrame()
        sep.setFrameShape(QFrame.HLine)
        sep.setStyleSheet("color:#1E293B;")

        modules_lbl = QLabel(
            "Modules Included:\n"
            "  💾  Module 1 – Data Recovery\n"
            "  🔒  Module 2 – Anti-Forensic / Data Wiping\n"
            "  #   Module 3 – Cryptography & Hash Analysis\n"
            "  📊  Module 4 – Log Analyzer\n"
            "  🌐  Module 5 – OSINT Platform\n"
            "  📁  Module 6 – Reports\n"
            "  ⚙️  Module 7 – Settings"
        )
        modules_lbl.setStyleSheet("color:#E2E8F0; font-size:13px; line-height:1.6; font-weight:500;")

        stack = QLabel("Built with: Python 3.10+  │  PyQt5  │  matplotlib  │  networkx  │  reportlab  │  psutil")
        stack.setStyleSheet("color:#64748B; font-size:12px;")

        for w in [title, sub, version, sep, modules_lbl, stack]:
            layout.addWidget(w)
        return tab

    # ── User management actions ───────────────────────────────────────────
    def _refresh_users(self):
        users = auth.get_all_users()
        self.users_table.setRowCount(0)
        for uname, info in users.items():
            row = self.users_table.rowCount()
            self.users_table.insertRow(row)
            role = info["role"]
            role_info = ROLES.get(role, {})
            color = role_info.get("color", "#94A3B8")
            perms = ", ".join(role_info.get("permissions", []))
            vals = [uname, info["full_name"], role_info.get("label", role), perms]
            for col, val in enumerate(vals):
                item = QTableWidgetItem(val)
                if col == 2:
                    item.setForeground(QColor(color))
                self.users_table.setItem(row, col, item)

    def _add_user(self):
        dlg = AddUserDialog(self)
        if dlg.exec_():
            v = dlg.get_values()
            if not v["username"] or not v["password"]:
                QMessageBox.warning(self, "Incomplete", "Username and password required.")
                return
            auth.add_user(v["username"], v["password"], v["role"], v["full_name"])
            self._refresh_users()

    def _remove_user(self):
        rows = self.users_table.selectedItems()
        if not rows:
            return
        uname = self.users_table.item(rows[0].row(), 0).text()
        if uname == "admin":
            QMessageBox.warning(self, "Restricted", "Cannot remove the admin account.")
            return
        reply = QMessageBox.question(self, "Remove User", f"Remove user '{uname}'?",
                                     QMessageBox.Yes | QMessageBox.No)
        if reply == QMessageBox.Yes:
            auth.remove_user(uname)
            self._refresh_users()

    def _change_role(self):
        rows = self.users_table.selectedItems()
        if not rows:
            return
        uname = self.users_table.item(rows[0].row(), 0).text()
        new_role = self.role_change_combo.currentText()
        auth.update_user_role(uname, new_role)
        self._refresh_users()

    def _change_password(self):
        old  = self.old_pass.text()
        new  = self.new_pass.text()
        conf = self.conf_pass.text()
        user = get_current_user()
        if not user: return
        if not auth.verify_password(user["username"], old):
            QMessageBox.critical(self, "Error", "Current password incorrect."); return
        if new != conf:
            QMessageBox.warning(self, "Mismatch", "New passwords do not match."); return
        if len(new) < 6:
            QMessageBox.warning(self, "Weak", "Password must be at least 6 characters."); return
        # Use the new salt-based hash
        import secrets, hashlib
        uname = user["username"]
        salt  = secrets.token_hex(16)
        auth._users[uname]["salt"]          = salt
        auth._users[uname]["password_hash"] = hashlib.sha256((salt + new).encode()).hexdigest()
        auth._save_users(auth._users)
        log_action("SETTINGS", "Password changed by user")
        QMessageBox.information(self, "Success", "Password changed successfully.")
        self.old_pass.clear(); self.new_pass.clear(); self.conf_pass.clear()

    # ── Audit log ─────────────────────────────────────────────────────────
    def _refresh_audit(self):
        log = auth.get_audit_log()
        self.audit_table.setRowCount(0)
        for entry in reversed(log):
            row = self.audit_table.rowCount()
            self.audit_table.insertRow(row)
            color_map = {"AUTH": "#F97316", "DATA_RECOVERY": "#38BDF8", "DATA_WIPING": "#F87171",
                         "CRYPTOGRAPHY": "#C084FC", "LOG_ANALYZER": "#34D399",
                         "OSINT": "#FBBF24", "REPORTS": "#94A3B8",
                         "USER_MANAGEMENT": "#F43F5E", "SETTINGS": "#60A5FA", "APP": "#3B82F6", "NAVIGATION": "#64748B"}
            act_color = color_map.get(entry["action"], "#64748B")
            for col, key in enumerate(["timestamp", "user", "action", "description"]):
                item = QTableWidgetItem(entry[key])
                if col == 2:
                    item.setForeground(QColor(act_color))
                self.audit_table.setItem(row, col, item)
        self.audit_count.setText(f"{len(log)} entries")

    def _export_audit(self):
        from PyQt5.QtWidgets import QFileDialog
        dest = QFileDialog.getSaveFileName(self, "Export Audit Log", "audit_log.txt", "Text (*.txt)")[0]
        if not dest:
            return
        log = auth.get_audit_log()
        with open(dest, "w") as f:
            f.write("KLDF SUITE – AUDIT LOG\n")
            f.write("=" * 60 + "\n")
            for entry in log:
                f.write(f"[{entry['timestamp']}] [{entry['user']}] [{entry['action']}] {entry['description']}\n")
        QMessageBox.information(self, "Exported", f"Audit log saved to:\n{dest}")
        log_action("SETTINGS", f"Audit log exported to {dest}")

    # ── Theme ─────────────────────────────────────────────────────────────
    def _apply_theme(self, theme_name):
        self.theme_changed.emit(theme_name)
        log_action("SETTINGS", f"Theme changed to: {theme_name}")
