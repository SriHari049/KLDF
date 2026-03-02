"""
KLDF Suite – Global QSS Dark Forensic Theme
Deep Navy / Black / Electric Blue palette
"""

DARK_FORENSIC = """
/* ─── Base ─────────────────────────────────────────────────────────────── */
QMainWindow, QDialog, QWidget {
    background-color: #07090F;
    color: #C8D8E8;
    font-family: 'Segoe UI', 'Consolas', monospace;
    font-size: 13px;
}

/* ─── Header / Title Bar Area ───────────────────────────────────────────── */
#headerBar {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #0A0E1A, stop:0.5 #0D1526, stop:1 #0A0E1A);
    border-bottom: 2px solid #00BFFF;
}
#appTitle {
    color: #00BFFF;
    font-size: 22px;
    font-weight: bold;
    letter-spacing: 3px;
}
#appSubtitle {
    color: #5A8AAF;
    font-size: 11px;
    letter-spacing: 2px;
}
#userBadge {
    background-color: #0D2040;
    color: #00BFFF;
    border: 1px solid #00BFFF;
    border-radius: 4px;
    padding: 4px 10px;
    font-size: 12px;
}
#statusIndicator {
    background-color: #0A1A10;
    color: #00FF88;
    border: 1px solid #00FF88;
    border-radius: 4px;
    padding: 3px 8px;
    font-size: 11px;
}

/* ─── Sidebar Navigation ─────────────────────────────────────────────── */
#sidebar {
    background-color: #0A0E1A;
    border-right: 2px solid #001833;
    min-width: 220px;
    max-width: 220px;
}
#sidebarHeader {
    background-color: #050810;
    color: #00BFFF;
    font-size: 10px;
    font-weight: bold;
    letter-spacing: 2px;
    padding: 8px 12px;
    border-bottom: 1px solid #001833;
}
QTreeWidget {
    background-color: #0A0E1A;
    color: #8BAAC8;
    border: none;
    outline: none;
    font-size: 13px;
}
QTreeWidget::item {
    padding: 8px 6px;
    border-radius: 4px;
    margin: 1px 4px;
}
QTreeWidget::item:hover {
    background-color: #0D2040;
    color: #00BFFF;
}
QTreeWidget::item:selected {
    background-color: #003366;
    color: #00BFFF;
    border-left: 3px solid #00BFFF;
}
QTreeWidget::branch {
    background-color: transparent;
}
QTreeWidget::branch:has-children:closed {
    image: none;
}
QTreeWidget::branch:has-children:open {
    image: none;
}

/* ─── Central Workspace ──────────────────────────────────────────────── */
#workspace {
    background-color: #07090F;
}
#moduleHeader {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #0D1526, stop:1 #07090F);
    border-bottom: 1px solid #001833;
    padding: 12px 20px;
}
#moduleTitle {
    color: #00BFFF;
    font-size: 18px;
    font-weight: bold;
    letter-spacing: 1px;
}
#moduleBreadcrumb {
    color: #3A5A7A;
    font-size: 11px;
}

/* ─── Status Bar ─────────────────────────────────────────────────────── */
QStatusBar {
    background-color: #050810;
    color: #5A7A9A;
    border-top: 1px solid #001833;
    font-size: 11px;
}
QStatusBar::item {
    border: none;
}

/* ─── Buttons ────────────────────────────────────────────────────────── */
QPushButton {
    background-color: #0D2040;
    color: #00BFFF;
    border: 1px solid #00BFFF;
    border-radius: 5px;
    padding: 7px 18px;
    font-size: 12px;
    font-weight: bold;
    letter-spacing: 0.5px;
}
QPushButton:hover {
    background-color: #003366;
    border-color: #33CCFF;
    color: #33CCFF;
}
QPushButton:pressed {
    background-color: #004488;
    border-color: #0099DD;
}
QPushButton:disabled {
    background-color: #0A0E1A;
    color: #334455;
    border-color: #1A2A3A;
}
QPushButton#dangerBtn {
    background-color: #200808;
    color: #FF4444;
    border-color: #FF4444;
}
QPushButton#dangerBtn:hover {
    background-color: #3A0A0A;
    border-color: #FF6666;
    color: #FF6666;
}
QPushButton#successBtn {
    background-color: #082010;
    color: #00FF88;
    border-color: #00FF88;
}
QPushButton#warningBtn {
    background-color: #1A1400;
    color: #FFB800;
    border-color: #FFB800;
}

/* ─── ComboBox ───────────────────────────────────────────────────────── */
QComboBox {
    background-color: #0D1526;
    color: #00BFFF;
    border: 1px solid #003366;
    border-radius: 5px;
    padding: 6px 12px;
    font-size: 12px;
    min-width: 140px;
}
QComboBox:hover {
    border-color: #00BFFF;
}
QComboBox::drop-down {
    border: none;
    width: 24px;
}
QComboBox::down-arrow {
    width: 10px;
    height: 10px;
}
QComboBox QAbstractItemView {
    background-color: #0D1526;
    color: #C8D8E8;
    border: 1px solid #003366;
    selection-background-color: #003366;
    selection-color: #00BFFF;
}

/* ─── Line Edit ──────────────────────────────────────────────────────── */
QLineEdit {
    background-color: #0D1526;
    color: #C8D8E8;
    border: 1px solid #1A3A5A;
    border-radius: 5px;
    padding: 6px 10px;
    font-size: 13px;
}
QLineEdit:focus {
    border-color: #00BFFF;
    background-color: #0E1830;
}

/* ─── Text Edit / Log ────────────────────────────────────────────────── */
QTextEdit, QPlainTextEdit {
    background-color: #050810;
    color: #00CC88;
    border: 1px solid #001833;
    border-radius: 4px;
    font-family: 'Consolas', monospace;
    font-size: 12px;
    padding: 6px;
}

/* ─── Progress Bar ───────────────────────────────────────────────────── */
QProgressBar {
    background-color: #0A0E1A;
    border: 1px solid #001833;
    border-radius: 6px;
    text-align: center;
    color: #C8D8E8;
    font-size: 11px;
    height: 20px;
}
QProgressBar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #003399, stop:0.5 #00BFFF, stop:1 #003399);
    border-radius: 6px;
}
QProgressBar#dangerProgress::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #660000, stop:0.5 #FF4444, stop:1 #660000);
    border-radius: 6px;
}

/* ─── Tab Widget ─────────────────────────────────────────────────────── */
QTabWidget::pane {
    background-color: #07090F;
    border: 1px solid #001833;
    border-top: 2px solid #00BFFF;
}
QTabBar::tab {
    background-color: #0A0E1A;
    color: #5A7A9A;
    border: 1px solid #001833;
    border-bottom: none;
    padding: 8px 18px;
    margin-right: 2px;
    border-top-left-radius: 5px;
    border-top-right-radius: 5px;
    font-size: 12px;
}
QTabBar::tab:selected {
    background-color: #0D1526;
    color: #00BFFF;
    border-top: 2px solid #00BFFF;
}
QTabBar::tab:hover {
    background-color: #0D2040;
    color: #33CCFF;
}

/* ─── Table Widget ───────────────────────────────────────────────────── */
QTableWidget {
    background-color: #07090F;
    color: #C8D8E8;
    border: 1px solid #001833;
    gridline-color: #0D1526;
    font-size: 12px;
}
QTableWidget::item {
    padding: 5px 8px;
}
QTableWidget::item:selected {
    background-color: #003366;
    color: #00BFFF;
}
QHeaderView::section {
    background-color: #0D1526;
    color: #00BFFF;
    border: none;
    border-right: 1px solid #001833;
    border-bottom: 2px solid #00BFFF;
    padding: 7px 10px;
    font-size: 11px;
    font-weight: bold;
    letter-spacing: 0.5px;
}

/* ─── Tree Widget (Results) ──────────────────────────────────────────── */
QTreeWidget#resultsTree {
    background-color: #050810;
    color: #C8D8E8;
    border: 1px solid #001833;
    font-size: 12px;
}
QTreeWidget#resultsTree::item:selected {
    background-color: #003366;
    color: #00BFFF;
}

/* ─── Group Box ──────────────────────────────────────────────────────── */
QGroupBox {
    color: #00BFFF;
    border: 1px solid #001833;
    border-radius: 6px;
    margin-top: 10px;
    padding-top: 8px;
    font-size: 12px;
    font-weight: bold;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 6px;
    color: #00BFFF;
}

/* ─── Scroll Bar ─────────────────────────────────────────────────────── */
QScrollBar:vertical {
    background-color: #07090F;
    width: 8px;
    border-radius: 4px;
}
QScrollBar::handle:vertical {
    background-color: #1A3A5A;
    border-radius: 4px;
    min-height: 30px;
}
QScrollBar::handle:vertical:hover {
    background-color: #00BFFF;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
QScrollBar:horizontal {
    background-color: #07090F;
    height: 8px;
    border-radius: 4px;
}
QScrollBar::handle:horizontal {
    background-color: #1A3A5A;
    border-radius: 4px;
    min-width: 30px;
}
QScrollBar::handle:horizontal:hover {
    background-color: #00BFFF;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0px;
}

/* ─── Splitter ───────────────────────────────────────────────────────── */
QSplitter::handle {
    background-color: #001833;
}
QSplitter::handle:hover {
    background-color: #00BFFF;
}

/* ─── Label ──────────────────────────────────────────────────────────── */
QLabel {
    color: #C8D8E8;
}
QLabel#sectionLabel {
    color: #5A8AAF;
    font-size: 11px;
    font-weight: bold;
    letter-spacing: 1px;
}
QLabel#warningLabel {
    background-color: #1A0800;
    color: #FFB800;
    border: 1px solid #FFB800;
    border-radius: 5px;
    padding: 8px 12px;
}
QLabel#errorLabel {
    background-color: #200808;
    color: #FF4444;
    border: 1px solid #FF4444;
    border-radius: 5px;
    padding: 8px 12px;
}
QLabel#infoLabel {
    background-color: #001A33;
    color: #00BFFF;
    border: 1px solid #003366;
    border-radius: 5px;
    padding: 8px 12px;
}

/* ─── Spin Box, Date Edit ────────────────────────────────────────────── */
QSpinBox, QDoubleSpinBox, QDateEdit {
    background-color: #0D1526;
    color: #C8D8E8;
    border: 1px solid #1A3A5A;
    border-radius: 5px;
    padding: 5px 8px;
}
QSpinBox:focus, QDateEdit:focus {
    border-color: #00BFFF;
}

/* ─── Check Box ──────────────────────────────────────────────────────── */
QCheckBox {
    color: #C8D8E8;
    spacing: 8px;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border: 1px solid #1A3A5A;
    border-radius: 3px;
    background-color: #0D1526;
}
QCheckBox::indicator:checked {
    background-color: #0066CC;
    border-color: #00BFFF;
}

/* ─── Tooltip ────────────────────────────────────────────────────────── */
QToolTip {
    background-color: #0D1526;
    color: #00BFFF;
    border: 1px solid #00BFFF;
    padding: 5px 8px;
    border-radius: 4px;
    font-size: 11px;
}

/* ─── Message Box ────────────────────────────────────────────────────── */
QMessageBox {
    background-color: #0A0E1A;
    color: #C8D8E8;
}
QMessageBox QPushButton {
    min-width: 80px;
}
"""

CYBER_BLUE = DARK_FORENSIC  # alias for now; can be expanded

HIGH_CONTRAST = """
QMainWindow, QDialog, QWidget {
    background-color: #000000;
    color: #FFFFFF;
    font-family: 'Segoe UI', monospace;
    font-size: 13px;
}
QPushButton {
    background-color: #000000;
    color: #FFFF00;
    border: 2px solid #FFFF00;
    border-radius: 4px;
    padding: 7px 16px;
}
QPushButton:hover { background-color: #333300; }
QTreeWidget, QTableWidget, QTextEdit {
    background-color: #000000; color: #FFFFFF; border: 2px solid #FFFFFF;
}
QProgressBar { background: #000; border: 2px solid #FFF; }
QProgressBar::chunk { background: #FFFF00; }
"""

THEMES = {
    "Dark Forensic": """
/* ─── Base ─────────────────────────────────────────────────────────────── */
QMainWindow, QDialog, QWidget {
    background-color: #07090F;
    color: #E2E8F0;
    font-family: 'Inter', 'Segoe UI', 'Roboto', sans-serif;
    font-size: 13px;
}

/* ─── Header / Title Bar Area ───────────────────────────────────────────── */
#headerBar {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #040608, stop:0.5 #0A111E, stop:1 #040608);
    border-bottom: 2px solid #00BFFF;
}
#appTitle {
    color: #00BFFF;
    font-size: 24px;
    font-weight: 800;
    letter-spacing: 4px;
}
#appSubtitle {
    color: #64748B;
    font-size: 11px;
    letter-spacing: 2px;
    text-transform: uppercase;
}
#userBadge {
    background-color: rgba(13, 32, 64, 0.7);
    color: #00BFFF;
    border: 1px solid rgba(0, 191, 255, 0.3);
    border-radius: 6px;
    padding: 5px 12px;
    font-size: 12px;
    font-weight: bold;
}
#statusIndicator {
    background-color: rgba(10, 26, 16, 0.8);
    color: #00FF88;
    border: 1px solid rgba(0, 255, 136, 0.3);
    border-radius: 6px;
    padding: 4px 10px;
    font-size: 11px;
    font-weight: bold;
}

/* ─── Sidebar Navigation ─────────────────────────────────────────────── */
#sidebar {
    background-color: #0B1120;
    border-right: 1px solid #1E293B;
    min-width: 250px;
    max-width: 250px;
}
#sidebarHeader {
    background-color: #070B14;
    color: #00BFFF;
    font-size: 10px;
    font-weight: 800;
    letter-spacing: 2px;
    padding: 12px 16px;
    border-bottom: 1px solid #1E293B;
    text-transform: uppercase;
}
QTreeWidget {
    background-color: transparent;
    color: #94A3B8;
    border: none;
    outline: none;
    font-size: 13px;
}
QTreeWidget::item {
    padding: 10px 8px;
    border-radius: 6px;
    margin: 2px 8px;
}
QTreeWidget::item:hover {
    background-color: rgba(15, 23, 42, 0.8);
    color: #38BDF8;
}
QTreeWidget::item:selected {
    background-color: rgba(2, 132, 199, 0.15);
    color: #00BFFF;
    border-left: 3px solid #00BFFF;
    font-weight: bold;
}
QTreeWidget::branch { background-color: transparent; }
QTreeWidget::branch:has-children:closed { image: none; }
QTreeWidget::branch:has-children:open { image: none; }

/* ─── Central Workspace ──────────────────────────────────────────────── */
#workspace {
    background-color: #04060A;
}
#moduleHeader {
    background: #0B1120;
    border-bottom: 1px solid #1E293B;
    padding: 14px 24px;
}
#moduleTitle {
    color: #F8FAFC;
    font-size: 20px;
    font-weight: 800;
    letter-spacing: 1px;
}
#moduleBreadcrumb {
    color: #64748B;
    font-size: 12px;
    font-weight: 600;
}

/* ─── Status Bar ─────────────────────────────────────────────────────── */
QStatusBar {
    background-color: #070B14;
    color: #64748B;
    border-top: 1px solid #1E293B;
    font-size: 12px;
    font-weight: 500;
}
QStatusBar::item { border: none; }

/* ─── Buttons ────────────────────────────────────────────────────────── */
QPushButton {
    background-color: #0F172A;
    color: #38BDF8;
    border: 1px solid #1E293B;
    border-radius: 6px;
    padding: 8px 20px;
    font-size: 13px;
    font-weight: 600;
    letter-spacing: 0.5px;
}
QPushButton:hover {
    background-color: #1E293B;
    border-color: #38BDF8;
    color: #E0F2FE;
}
QPushButton:pressed {
    background-color: #0284C7;
    border-color: #0284C7;
    color: #FFFFFF;
}
QPushButton:disabled {
    background-color: #0F172A;
    color: #334155;
    border-color: #0F172A;
}
QPushButton#dangerBtn {
    background-color: rgba(153, 27, 27, 0.1);
    color: #F87171;
    border-color: rgba(248, 113, 113, 0.3);
}
QPushButton#dangerBtn:hover {
    background-color: #7F1D1D;
    color: #FECACA;
    border-color: #F87171;
}
QPushButton#successBtn {
    background-color: rgba(21, 128, 61, 0.1);
    color: #4ADE80;
    border-color: rgba(74, 222, 128, 0.3);
}
QPushButton#successBtn:hover {
    background-color: #14532D;
    color: #BBF7D0;
    border-color: #4ADE80;
}

/* ─── ComboBox ───────────────────────────────────────────────────────── */
QComboBox {
    background-color: #0F172A;
    color: #E2E8F0;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 8px 14px;
    font-size: 13px;
    font-weight: 500;
    min-width: 140px;
}
QComboBox:hover {
    border-color: #38BDF8;
}
QComboBox::drop-down {
    border: none;
    width: 30px;
}
QComboBox QAbstractItemView {
    background-color: #0F172A;
    color: #E2E8F0;
    border: 1px solid #38BDF8;
    selection-background-color: #1E293B;
    selection-color: #38BDF8;
    border-radius: 4px;
    outline: none;
}

/* ─── Line Edit ──────────────────────────────────────────────────────── */
QLineEdit, QSpinBox, QDoubleSpinBox, QDateEdit {
    background-color: #0F172A;
    color: #E2E8F0;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 8px 12px;
    font-size: 13px;
}
QLineEdit:focus, QSpinBox:focus {
    border-color: #38BDF8;
    background-color: #1E293B;
}

/* ─── Text Edit / Log ────────────────────────────────────────────────── */
QTextEdit, QPlainTextEdit {
    background-color: #0B1120;
    color: #4ADE80;
    border: 1px solid #1E293B;
    border-radius: 6px;
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 13px;
    padding: 10px;
}

/* ─── Progress Bar ───────────────────────────────────────────────────── */
QProgressBar {
    background-color: #0F172A;
    border: 1px solid #1E293B;
    border-radius: 8px;
    text-align: center;
    color: #F8FAFC;
    font-size: 11px;
    font-weight: bold;
    height: 20px;
}
QProgressBar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #0284C7, stop:1 #38BDF8);
    border-radius: 7px;
}

/* ─── Tab Widget ─────────────────────────────────────────────────────── */
QTabWidget::pane {
    background-color: transparent;
    border: 1px solid #1E293B;
    border-top: none;
    border-bottom-left-radius: 6px;
    border-bottom-right-radius: 6px;
}
QTabBar::tab {
    background-color: #0B1120;
    color: #64748B;
    border: 1px solid #1E293B;
    border-bottom: 1px solid #1E293B;
    padding: 10px 20px;
    margin-right: 2px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    font-size: 13px;
    font-weight: 600;
}
QTabBar::tab:selected {
    background-color: #0F172A;
    color: #38BDF8;
    border-bottom: 2px solid #38BDF8;
}
QTabBar::tab:hover:!selected {
    background-color: #1E293B;
    color: #94A3B8;
}

/* ─── Table Widget ───────────────────────────────────────────────────── */
QTableWidget {
    background-color: #04060A;
    color: #E2E8F0;
    border: 1px solid #1E293B;
    gridline-color: #1E293B;
    font-size: 13px;
    border-radius: 6px;
    outline: none;
}
QTableWidget::item { padding: 8px 10px; }
QTableWidget::item:selected {
    background-color: rgba(2, 132, 199, 0.2);
    color: #38BDF8;
}
QHeaderView::section {
    background-color: #0F172A;
    color: #94A3B8;
    border: none;
    border-right: 1px solid #1E293B;
    border-bottom: 1px solid #1E293B;
    padding: 10px 12px;
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 1px;
    text-transform: uppercase;
}

/* ─── Group Box ──────────────────────────────────────────────────────── */
QGroupBox {
    color: #38BDF8;
    border: 1px solid #1E293B;
    border-radius: 8px;
    margin-top: 14px;
    padding-top: 16px;
    font-size: 12px;
    font-weight: 800;
    letter-spacing: 0.5px;
    background-color: rgba(15, 23, 42, 0.3);
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    top: 0px;
    padding: 0 8px;
    color: #38BDF8;
}

/* ─── Scroll Bar ─────────────────────────────────────────────────────── */
QScrollBar:vertical {
    background-color: transparent;
    width: 8px;
    border-radius: 4px;
}
QScrollBar::handle:vertical {
    background-color: #334155;
    border-radius: 4px;
    min-height: 40px;
}
QScrollBar::handle:vertical:hover { background-color: #475569; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }

QScrollBar:horizontal {
    background-color: transparent;
    height: 8px;
    border-radius: 4px;
}
QScrollBar::handle:horizontal {
    background-color: #334155;
    border-radius: 4px;
    min-width: 40px;
}
QScrollBar::handle:horizontal:hover { background-color: #475569; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0px; }

/* ─── Scroll Area ─────────────────────────────────────────────────────── */
QScrollArea {
    border: none;
    background-color: transparent;
}
QScrollArea > QWidget > QWidget {
    background-color: transparent;
}

/* ─── Splitter ───────────────────────────────────────────────────────── */
QSplitter::handle {
    background-color: #1E293B;
}
QSplitter::handle:hover {
    background-color: #38BDF8;
}

/* ─── Label ──────────────────────────────────────────────────────────── */
QLabel { color: #E2E8F0; }
QLabel#sectionLabel {
    color: #64748B;
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 1px;
    text-transform: uppercase;
}
QLabel#warningLabel {
    background-color: rgba(180, 83, 9, 0.1);
    color: #F59E0B;
    border: 1px solid rgba(245, 158, 11, 0.3);
    border-radius: 6px;
    padding: 10px 14px;
    font-weight: 500;
}
QLabel#errorLabel {
    background-color: rgba(153, 27, 27, 0.1);
    color: #F87171;
    border: 1px solid rgba(248, 113, 113, 0.3);
    border-radius: 6px;
    padding: 10px 14px;
    font-weight: 500;
}
QLabel#infoLabel {
    background-color: rgba(2, 132, 199, 0.1);
    color: #38BDF8;
    border: 1px solid rgba(56, 189, 248, 0.3);
    border-radius: 6px;
    padding: 10px 14px;
    font-weight: 500;
}

/* ─── Check Box ──────────────────────────────────────────────────────── */
QCheckBox {
    color: #E2E8F0;
    spacing: 10px;
    font-weight: 500;
}
QCheckBox::indicator {
    width: 18px;
    height: 18px;
    border: 1px solid #334155;
    border-radius: 4px;
    background-color: #0F172A;
}
QCheckBox::indicator:checked {
    background-color: #0284C7;
    border-color: #38BDF8;
}

/* ─── Message Box ────────────────────────────────────────────────────── */
QMessageBox {
    background-color: #0B1120;
    color: #E2E8F0;
}
QMessageBox QPushButton {
    min-width: 90px;
    padding: 8px 16px;
}
""",
    "Cyber Blue": CYBER_BLUE,
    "High Contrast": HIGH_CONTRAST,
}
