"""
KLDF Suite – Main Application Entry Point
"""
import sys
import os
import datetime
import psutil
from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QFrame, QSplitter, QStackedWidget,
    QTreeWidget, QTreeWidgetItem, QStatusBar, QProgressBar,
    QSizePolicy, QSpacerItem, QGridLayout
)
from PyQt5.QtCore import Qt, QTimer, QSize
from PyQt5.QtGui import QFont, QIcon, QColor

# Core modules
from core.theme import THEMES
from core.auth import LoginDialog, get_current_user, log_action, ROLES, can_access_module

# Feature modules
from modules.data_recovery.widget   import DataRecoveryWidget
from modules.data_wiping.widget     import DataWipingWidget
from modules.cryptography.widget    import CryptographyWidget
from modules.log_analyzer.widget    import LogAnalyzerWidget
from modules.osint.widget           import OSINTWidget
from modules.reports.widget         import ReportsWidget
from modules.settings.widget        import SettingsWidget

# Init package paths
sys.path.insert(0, os.path.dirname(__file__))

# ── NAV STRUCTURE ────────────────────────────────────────────────────────────
NAV_TREE = [
    ("🔍  FORENSICS", [
        ("  💾  Data Recovery",     "data_recovery"),
        ("  🔒  Anti-Forensic",     "data_wiping"),
    ]),
    ("🔐  CRYPTOGRAPHY", [
        ("  #   Hash & Analysis",   "cryptography"),
    ]),
    ("📊  ANALYSIS", [
        ("  📄  Log Analyzer",      "log_analyzer"),
        ("  🌐  OSINT Platform",    "osint"),
    ]),
    ("📋  REPORTS", [
        ("  📁  All Reports",       "reports"),
    ]),
    ("⚙️  SYSTEM", [
        ("  ⚙️  Settings",          "settings"),
    ]),
]

MODULE_META = {
    "data_recovery": ("Data Recovery",    "FORENSICS › Data Recovery"),
    "data_wiping":   ("Anti-Forensic",    "FORENSICS › Anti-Forensic / Data Wiping"),
    "cryptography":  ("Cryptography",     "CRYPTOGRAPHY › Hash Generator & Analyzer"),
    "log_analyzer":  ("Log Analyzer",     "ANALYSIS › Log Analyzer"),
    "osint":         ("OSINT Platform",   "ANALYSIS › Open Source Intelligence"),
    "reports":       ("Reports",          "REPORTS › Centralized Report Manager"),
    "settings":      ("Settings",         "SYSTEM › Settings & Configuration"),
}


class HeaderBar(QFrame):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("headerBar")
        self.setFixedHeight(70)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(20, 8, 20, 8)
        layout.setSpacing(12)

        # Left: brand
        brand_layout = QVBoxLayout()
        brand_layout.setSpacing(0)
        title = QLabel("KLDF SUITE")
        title.setObjectName("appTitle")
        sub = QLabel("INTEGRATED CYBER FORENSICS & SECURITY PLATFORM")
        sub.setObjectName("appSubtitle")
        brand_layout.addWidget(title)
        brand_layout.addWidget(sub)

        # Center: spacer
        spacer = QSpacerItem(40, 20, QSizePolicy.Expanding, QSizePolicy.Minimum)

        # Right: system info + user badge
        right_layout = QHBoxLayout()
        right_layout.setSpacing(10)

        self.cpu_label = QLabel("CPU: 0%")
        self.cpu_label.setStyleSheet("color:#64748B; font-size:11px; font-weight:600;")
        self.ram_label = QLabel("RAM: 0%")
        self.ram_label.setStyleSheet("color:#64748B; font-size:11px; font-weight:600;")

        self.status_dot = QLabel("● ONLINE")
        self.status_dot.setObjectName("statusIndicator")

        user = get_current_user()
        role_info = ROLES.get(user["role"], {}) if user else {}
        user_text = f"👤  {user['full_name'].upper()}  [{role_info.get('label','?')}]" if user else "👤  GUEST"
        self.user_badge = QLabel(user_text)
        self.user_badge.setObjectName("userBadge")
        if user:
            color = role_info.get("color", "#38BDF8")
            self.user_badge.setStyleSheet(
                f"background-color:#0F172A; color:{color}; "
                f"border:1px solid {color}; border-radius:4px; padding:4px 10px; font-size:12px; font-weight:700;"
            )

        self.logout_btn = QPushButton("🚪 Logout")
        self.logout_btn.setStyleSheet(
            "QPushButton { background:#220000; color:#FF4444; border:1px solid #AA0000; "
            "border-radius:4px; padding:4px 10px; font-size:12px; font-weight:700; }"
            "QPushButton:hover { background:#440000; }"
        )
        self.logout_btn.setCursor(Qt.PointingHandCursor)
        def _do_logout():
            mw = self.window()
            if hasattr(mw, 'logout_requested'):
                mw.logout_requested = True
            mw.close()
        self.logout_btn.clicked.connect(_do_logout)

        right_layout.addWidget(self.cpu_label)
        right_layout.addWidget(self.ram_label)
        right_layout.addWidget(self.status_dot)
        right_layout.addWidget(self.user_badge)
        right_layout.addWidget(self.logout_btn)

        layout.addLayout(brand_layout)
        layout.addItem(spacer)
        layout.addLayout(right_layout)

        # Timer to update CPU/RAM
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._update_stats)
        self._timer.start(2000)
        self._update_stats()

    def _update_stats(self):
        cpu = psutil.cpu_percent(interval=None)
        ram = psutil.virtual_memory().percent
        self.cpu_label.setText(f"CPU: {cpu:.0f}%")
        self.ram_label.setText(f"RAM: {ram:.0f}%")
        cpu_color = "#34D399" if cpu < 60 else ("#FBBF24" if cpu < 85 else "#F87171")
        self.cpu_label.setStyleSheet(f"color:{cpu_color}; font-size:11px; font-weight:600;")


class SidebarNav(QFrame):
    def __init__(self, on_select_cb, parent=None):
        super().__init__(parent)
        self.setObjectName("sidebar")
        self._on_select = on_select_cb
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Sidebar header label
        hdr = QLabel("NAVIGATION")
        hdr.setObjectName("sidebarHeader")
        layout.addWidget(hdr)

        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setIndentation(0)
        self.tree.setAnimated(True)
        self.tree.setExpandsOnDoubleClick(False)
        self.tree.itemClicked.connect(self._on_item_clicked)
        self.tree.setFocusPolicy(Qt.NoFocus)

        for group_name, items in NAV_TREE:
            group_item = QTreeWidgetItem([group_name])
            group_item.setFlags(group_item.flags() & ~Qt.ItemIsSelectable)
            group_item.setForeground(0, QColor("#94A3B8"))
            font = group_item.font(0)
            font.setBold(True)
            font.setPointSize(10)
            group_item.setFont(0, font)
            group_item.setSizeHint(0, QSize(0, 32))

            for item_name, module_key in items:
                child = QTreeWidgetItem([item_name])
                child.setData(0, Qt.UserRole, module_key)
                child.setSizeHint(0, QSize(0, 38))
                group_item.addChild(child)

            self.tree.addTopLevelItem(group_item)
            group_item.setExpanded(True)

        layout.addWidget(self.tree)
        layout.addStretch()

        # Version label
        ver_label = QLabel("KLDF Suite v1.0.0\n© 2026 Forensic Solutions")
        ver_label.setStyleSheet("color:#475569; font-size:10px; font-weight: 500; padding:8px 12px;")
        layout.addWidget(ver_label)

    def _on_item_clicked(self, item, _col):
        key = item.data(0, Qt.UserRole)
        if key:
            self._on_select(key)

    def highlight(self, module_key):
        it = self.tree.findItems("", Qt.MatchContains | Qt.MatchRecursive)
        for item in it:
            if item.data(0, Qt.UserRole) == module_key:
                self.tree.setCurrentItem(item)
                break


class ModuleHeader(QFrame):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("moduleHeader")
        self.setFixedHeight(52)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(20, 0, 20, 0)
        layout.setSpacing(8)

        self.breadcrumb = QLabel("HOME")
        self.breadcrumb.setObjectName("moduleBreadcrumb")

        sep = QLabel(">")
        sep.setStyleSheet("color:#475569;")

        self.title_label = QLabel("Dashboard")
        self.title_label.setObjectName("moduleTitle")

        layout.addWidget(self.breadcrumb)
        layout.addWidget(sep)
        layout.addWidget(self.title_label)
        layout.addStretch()

        self.time_label = QLabel("")
        self.time_label.setStyleSheet("color:#64748B; font-size:12px; font-weight:500;")
        layout.addWidget(self.time_label)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(1000)
        self._tick()

    def _tick(self):
        self.time_label.setText(datetime.datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))

    def set_module(self, title, breadcrumb):
            self.title_label.setText(title)
            self.breadcrumb.setText(breadcrumb)

    class TopBarControls(QWidget):
        def __init__(self, on_home, parent=None):
            super().__init__(parent)
            layout = QHBoxLayout(self)
            layout.setContentsMargins(0,0,0,0)
            btn = QPushButton("🏠  Back to Tool Hub")
            btn.setStyleSheet(
                "QPushButton { background:#0F172A; color:#38BDF8; border:1px solid #1E293B; "
                "border-radius:6px; font-size:12px; font-weight:700; padding:6px 14px; }"
                "QPushButton:hover { background:#1E293B; color:#E0F2FE; border-color:#38BDF8; }"
            )
            btn.clicked.connect(on_home)
            layout.addWidget(btn)


class WelcomeWidget(QWidget):
    """Dashboard shown on launch before selecting a module. Shows tool cards."""
    def __init__(self, on_module_selected, parent=None):
        super().__init__(parent)
        self._on_module_selected = on_module_selected
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(40, 40, 40, 40)
        layout.setAlignment(Qt.AlignTop | Qt.AlignHCenter)
        layout.setSpacing(30)

        # Header branding
        header = QWidget()
        hl = QVBoxLayout(header)
        hl.setAlignment(Qt.AlignCenter)
        icon = QLabel("🔬")
        icon.setStyleSheet("font-size: 64px;")
        icon.setAlignment(Qt.AlignCenter)
        title = QLabel("KLDF SUITE TOOL HUB")
        title.setStyleSheet("color: #38BDF8; font-size: 32px; font-weight: 800; letter-spacing: 6px;")
        title.setAlignment(Qt.AlignCenter)
        sub = QLabel("Select a forensic or security module below to begin your analysis.")
        sub.setStyleSheet("color: #94A3B8; font-size: 15px; font-weight: 500;")
        sub.setAlignment(Qt.AlignCenter)
        hl.addWidget(icon)
        hl.addWidget(title)
        hl.addWidget(sub)
        layout.addWidget(header)

        # Tool grid
        grid_frame = QWidget()
        grid = QGridLayout(grid_frame)
        grid.setSpacing(20)

        cards = [
            ("💾  Data Recovery", "data_recovery", "Scan raw drives and recover deleted or corrupted files.", "#38BDF8"),
            ("🔒  Anti-Forensic Wiping", "data_wiping", "Securely overwrite and destroy target data beyond recovery.", "#F87171"),
            ("🔐  Cryptography", "cryptography", "Generate hashes and execute dictionary or brute-force cracking.", "#C084FC"),
            ("📄  Log Analyzer", "log_analyzer", "Ingest and analyze server, firewall, or web logs for malicious events.", "#FBBF24"),
            ("🌐  OSINT Platform", "osint", "Gather Open Source Intelligence on IPs, Domains, and Emails.", "#34D399"),
            ("📋  Report Center", "reports", "Manage, view, and export all generated incident reports.", "#60A5FA"),
            ("⚙️  System Settings", "settings", "Configure global suite preferences, themes, and integrations.", "#94A3B8"),
        ]

        row, col = 0, 0
        for name, key, desc, color in cards:
            btn = QPushButton()
            btn.setFixedSize(300, 120)
            btn.setCursor(Qt.PointingHandCursor)
            
            # CSS for hover pop
            btn.setStyleSheet(f"""
                QPushButton {{
                    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                        stop:0 #0F172A, stop:1 #020617);
                    border: 1px solid #1E293B;
                    border-radius: 12px;
                    text-align: left;
                    padding: 16px;
                }}
                QPushButton:hover {{
                    border: 1px solid {color};
                    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                        stop:0 #1E293B, stop:1 #0F172A);
                }}
            """)

            btn_layout = QVBoxLayout(btn)
            btn_layout.setContentsMargins(15, 10, 15, 10)
            btn_layout.setSpacing(5)

            title_lbl = QLabel(name)
            title_lbl.setStyleSheet(f"color: {color}; font-size: 17px; font-weight: 800; border:none; background:transparent; letter-spacing: 0.5px;")
            title_lbl.setAttribute(Qt.WA_TransparentForMouseEvents)

            desc_lbl = QLabel(desc)
            desc_lbl.setStyleSheet("color: #94A3B8; font-size: 12px; font-weight: 500; border:none; background:transparent; line-height: 1.4;")
            desc_lbl.setWordWrap(True)
            desc_lbl.setAttribute(Qt.WA_TransparentForMouseEvents)

            btn_layout.addWidget(title_lbl)
            btn_layout.addWidget(desc_lbl)
            btn_layout.addStretch()

            btn.clicked.connect(lambda _, k=key: self._on_module_selected(k))

            grid.addWidget(btn, row, col)
            col += 1
            if col > 2:
                col = 0
                row += 1

        layout.addWidget(grid_frame, 0, Qt.AlignHCenter)
        layout.addStretch()


class KLDFMainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("KLDF Suite – Cyber Forensics & Security Platform")
        self.setMinimumSize(1400, 850)
        self._current_theme = "Dark Forensic"
        self._modules = {}
        self._build_ui()
        self._apply_theme("Dark Forensic")
        log_action("APP", "Application launched")

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Header
        self.header = HeaderBar(self)
        root.addWidget(self.header)

        # Body: workspace only (sidebar removed logic)
        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)

        # Left sidebar (initially collapsed so Hub takes full screen)
        self.sidebar = SidebarNav(self._on_module_select, self)
        # We will keep sidebar but hide it on welcome
        self.sidebar.setVisible(False)
        body.addWidget(self.sidebar)

        # Workspace area
        ws_frame = QWidget()
        ws_frame.setObjectName("workspace")
        ws_layout = QVBoxLayout(ws_frame)
        ws_layout.setContentsMargins(0, 0, 0, 0)
        ws_layout.setSpacing(0)

        self.mod_header = ModuleHeader(self)
        
        # Add home button to header
        top_ctrl = self.mod_header.TopBarControls(self._go_home)
        self.mod_header.layout().insertWidget(3, top_ctrl)
        self.mod_header.setVisible(False) # hide header on welcome
        ws_layout.addWidget(self.mod_header)

        self.stack = QStackedWidget()
        ws_layout.addWidget(self.stack)
        body.addWidget(ws_frame, 1)

        root.addLayout(body)

        # Status bar
        self._build_status_bar()

        # Welcome screen (Tool Hub)
        self.welcome = WelcomeWidget(on_module_selected=self._on_module_select)
        self.stack.addWidget(self.welcome)
        self.stack.setCurrentWidget(self.welcome)

    def _build_status_bar(self):
        sb = QStatusBar()
        sb.setFixedHeight(28)
        self.setStatusBar(sb)

        self.sb_device = QLabel("  🖥  Devices: Detecting...")
        self.sb_device.setStyleSheet("color:#64748B; font-size:11px; font-weight: 500;")

        self.sb_progress_label = QLabel("  ⬛  Idle")
        self.sb_progress_label.setStyleSheet("color:#475569; font-size:11px; font-weight: 500;")

        self.sb_progress = QProgressBar()
        self.sb_progress.setFixedWidth(150)
        self.sb_progress.setFixedHeight(14)
        self.sb_progress.setValue(0)
        self.sb_progress.setVisible(False)

        self.sb_cpu = QLabel("  CPU: --  RAM: --")
        self.sb_cpu.setStyleSheet("color:#64748B; font-size:11px; font-weight: 500;")

        sb.addWidget(self.sb_device)
        sb.addWidget(self.sb_progress_label)
        sb.addWidget(self.sb_progress)
        sb.addPermanentWidget(self.sb_cpu)

        # Update status bar stats
        self._sb_timer = QTimer(self)
        self._sb_timer.timeout.connect(self._update_sb)
        self._sb_timer.start(3000)
        self._update_sb()

    def _update_sb(self):
        import psutil
        cpu = psutil.cpu_percent(interval=None)
        ram = psutil.virtual_memory().percent
        self.sb_cpu.setText(f"  CPU: {cpu:.0f}%  │  RAM: {ram:.0f}%  │  {datetime.datetime.now().strftime('%H:%M:%S')}  ")

        # Drive count
        try:
            disks = psutil.disk_partitions(all=False)
            self.sb_device.setText(f"  🖥  Devices: {len(disks)} drives detected")
        except Exception:
            pass

    def _get_module(self, key):
        if key not in self._modules:
            constructors = {
                "data_recovery": DataRecoveryWidget,
                "data_wiping":   DataWipingWidget,
                "cryptography":  CryptographyWidget,
                "log_analyzer":  LogAnalyzerWidget,
                "osint":         OSINTWidget,
                "reports":       ReportsWidget,
                "settings":      SettingsWidget,
            }
            cls = constructors.get(key)
            if cls:
                w = cls(self)
                if key == "settings":
                    w.theme_changed.connect(self._apply_theme)
                self._modules[key] = w
                self.stack.addWidget(w)
        return self._modules.get(key)

    def _access_denied_widget(self, module_name: str) -> QWidget:
        """Returns a styled access-denied panel."""
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setAlignment(Qt.AlignCenter)
        lay.setSpacing(14)
        icon = QLabel("🔒")
        icon.setStyleSheet("font-size:56px;")
        icon.setAlignment(Qt.AlignCenter)
        t = QLabel("ACCESS RESTRICTED")
        t.setStyleSheet("color:#F87171;font-size:24px;font-weight:900;letter-spacing:6px;")
        t.setAlignment(Qt.AlignCenter)
        u = get_current_user()
        role = ROLES.get(u.get("role",""),{}).get("label","Unknown") if u else "Guest"
        d = QLabel(f"Module:  {module_name}\n"
                   f"Your role:  {role}\n\n"
                   "This module requires elevated permissions.\n"
                   "Contact your administrator to request access.")
        d.setStyleSheet("color:#94A3B8;font-size:14px;font-weight:500;line-height:1.5;")
        d.setAlignment(Qt.AlignCenter); d.setWordWrap(True)
        btn = QPushButton("🏠  Return to Tool Hub")
        btn.setFixedWidth(240)
        btn.setStyleSheet(
            "QPushButton{background:#0F172A;color:#38BDF8;border:1px solid #1E293B;"
            "border-radius:6px;font-size:13px;font-weight:700;padding:10px 18px;}"
            "QPushButton:hover{background:#1E293B;color:#E0F2FE;border-color:#38BDF8;}")
        btn.clicked.connect(self._go_home)
        for ww in [icon, t, d, btn]: lay.addWidget(ww)
        return w

    def _on_module_select(self, key):
        # ── RBAC: check access before loading module ──────────────────────
        # Settings always open (user needs it to see their profile)
        if key != "settings" and not can_access_module(key):
            user = get_current_user()
            uname = user.get("username","?") if user else "?"
            log_action("ACCESS_DENIED", f"User '{uname}' blocked from '{key}'")
            # Show access-denied panel (create fresh each time)
            denied_key = f"__denied_{key}"
            if denied_key not in self._modules:
                meta = MODULE_META.get(key, (key, key))
                dw = self._access_denied_widget(meta[0])
                self._modules[denied_key] = dw
                self.stack.addWidget(dw)
            self.stack.setCurrentWidget(self._modules[denied_key])
            meta = MODULE_META.get(key, (key, key))
            self.mod_header.set_module(f"🔒 {meta[0]} — Restricted", meta[1])
            self.sidebar.highlight(key)
            self.sidebar.setVisible(False)
            self.mod_header.setVisible(True)
            return

        w = self._get_module(key)
        if w:
            self.stack.setCurrentWidget(w)
            meta = MODULE_META.get(key, (key, key))
            self.mod_header.set_module(meta[0], meta[1])
            self.sidebar.highlight(key)
            self.sidebar.setVisible(False)
            self.mod_header.setVisible(True)
            log_action("NAVIGATION", f"Opened module: {meta[0]}")

    def _go_home(self):
        self.stack.setCurrentWidget(self.welcome)
        self.sidebar.setVisible(False)
        self.mod_header.setVisible(False)
        log_action("NAVIGATION", "Returned to Tool Hub")

    def _apply_theme(self, theme_name):
        self._current_theme = theme_name
        stylesheet = THEMES.get(theme_name, THEMES["Dark Forensic"])
        QApplication.instance().setStyleSheet(stylesheet)

    def status_bar_progress(self, value, label=""):
        if label:
            self.sb_progress_label.setText(f"  ⚡  {label}")
        self.sb_progress.setValue(value)
        self.sb_progress.setVisible(value > 0)
        if value == 0:
            self.sb_progress_label.setText("  ⬛  Idle")


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("KLDF Suite")
    app.setApplicationVersion("1.0.0")

    # Apply initial theme early so login dialog looks right
    from core.theme import DARK_FORENSIC
    app.setStyleSheet(DARK_FORENSIC)

    while True:
        # Login
        login = LoginDialog()
        if not login.exec_():
            break
        if not login.was_accepted():
            break

        # Launch main window
        window = KLDFMainWindow()
        window.logout_requested = False
        window.showMaximized()
        
        app.exec_()

        # If window is closed explicitly via logout, loop around
        if not getattr(window, 'logout_requested', False):
            break

    sys.exit(0)


if __name__ == "__main__":
    main()
