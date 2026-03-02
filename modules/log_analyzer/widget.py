"""
KLDF Suite – Module 4: Log Analyzer
Premium redesign with real-time file tailing, live threat feed,
interactive charts, and advanced filtering.
"""
import os
import re
import datetime
import random
from collections import defaultdict, Counter
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox,
    QTabWidget, QTableWidget, QTableWidgetItem, QGroupBox, QFileDialog,
    QMessageBox, QFrame, QSplitter, QHeaderView, QLineEdit,
    QTextEdit, QAbstractItemView, QSizePolicy, QCheckBox, QGridLayout,
    QSpacerItem, QScrollArea, QProgressBar
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QTimer, QUrl, QMimeData
from PyQt5.QtGui import QColor, QFont, QDragEnterEvent, QDropEvent

from core.auth import log_action, get_current_user
from core.report_engine import generate_pdf
from core.log_parser import (
    parse_log_text, infer_log_type, calculate_risk_score,
    extract_top_ips, extract_timeline, LogTailer
)

# Optional matplotlib
try:
    import matplotlib
    matplotlib.use("Qt5Agg")
    from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg as FigureCanvas
    from matplotlib.figure import Figure
    MATPLOTLIB_OK = True
except ImportError:
    MATPLOTLIB_OK = False

# ── Constants ─────────────────────────────────────────────────────────────
SEVERITY_COLORS = {
    "CRITICAL": "#FF2020",
    "HIGH":     "#FF6600",
    "MEDIUM":   "#FFB800",
    "LOW":      "#00BFFF",
    "INFO":     "#5A8AAF",
}

SEVERITY_BG = {
    "CRITICAL": "#2A0505",
    "HIGH":     "#1E1000",
    "MEDIUM":   "#1A1400",
    "LOW":      "#001520",
    "INFO":     "#070B12",
}

LOG_TYPES = [
    "Auto-Detect",
    "firewall",
    "web",
    "syslog",
    "database",
    "windows_evtx",   # Windows Event Viewer text export
    "windows_csv",    # Windows Event Viewer CSV export
    "generic",
]

# ── Stylesheet ────────────────────────────────────────────────────────────
ANALYZER_STYLESHEET = """
QWidget {
    background-color: #04060A;
    color: #E2E8F0;
    font-family: 'Inter', 'Segoe UI', 'Roboto', sans-serif;
    font-size: 13px;
}

/* ── Tabs ────────────────────────────────────────────────────────────── */
QTabWidget::pane {
    border: 1px solid #1E293B;
    background: transparent;
    border-radius: 6px;
}
QTabBar::tab {
    background: #0B1120;
    border: 1px solid #1E293B;
    border-bottom: 1px solid #1E293B;
    color: #64748B;
    font-size: 13px;
    font-weight: 600;
    padding: 10px 18px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    margin-right: 2px;
}
QTabBar::tab:selected {
    background: #0F172A;
    color: #38BDF8;
    border-bottom: 2px solid #38BDF8;
}
QTabBar::tab:hover:!selected {
    background: #1E293B;
    color: #94A3B8;
}

/* ── GroupBox ─────────────────────────────────────────────────────────── */
QGroupBox {
    border: 1px solid #1E293B;
    border-radius: 8px;
    margin-top: 14px;
    padding-top: 14px;
    font-size: 12px;
    font-weight: 800;
    color: #38BDF8;
    background-color: rgba(15, 23, 42, 0.3);
    letter-spacing: 1px;
}
QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 12px; top: 0px;
    padding: 0 6px;
}

/* ── Buttons ──────────────────────────────────────────────────────────── */
QPushButton {
    background-color: #0F172A;
    border: 1px solid #1E293B;
    border-radius: 6px;
    color: #38BDF8;
    font-size: 13px;
    font-weight: 600;
    padding: 8px 16px;
}
QPushButton:hover {
    background-color: #1E293B;
    border-color: #38BDF8;
    color: #E0F2FE;
}
QPushButton:disabled {
    color: #334155;
    border-color: #04060A;
    background: #04060A;
}
#analyzeBtn {
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
        stop:0 #0284C7, stop:1 #38BDF8);
    border: none;
    border-radius: 6px;
    color: #FFFFFF;
    font-size: 14px;
    font-weight: 800;
    padding: 10px 24px;
}
#analyzeBtn:hover {
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
        stop:0 #0369A1, stop:1 #0284C7);
}
#liveBtn {
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
        stop:0 rgba(21, 128, 61, 0.2), stop:1 rgba(20, 83, 45, 0.4));
    border: 1px solid #4ADE80;
    color: #BBF7D0;
    font-size: 13px;
    font-weight: 800;
    padding: 8px 16px;
}
#liveBtn:hover {
    background: rgba(21, 128, 61, 0.5);
    border-color: #86EFAC;
    color: #FFFFFF;
}
#liveBtn[active="true"] {
    background: rgba(22, 163, 74, 0.8);
    border-color: #86EFAC;
    color: #FFFFFF;
}
#stopBtn {
    background: rgba(153, 27, 27, 0.1);
    border: 1px solid rgba(248, 113, 113, 0.3);
    color: #F87171;
}
#stopBtn:hover {
    background: #7F1D1D;
    border-color: #F87171;
    color: #FECACA;
}

/* ── Combos & LineEdits ────────────────────────────────────────────────_ */
QComboBox, QLineEdit {
    background: #0F172A;
    border: 1px solid #334155;
    border-radius: 6px;
    color: #E2E8F0;
    font-size: 13px;
    font-weight: 500;
    padding: 8px 12px;
}
QComboBox:hover, QLineEdit:focus { border-color: #38BDF8; }
QComboBox QAbstractItemView {
    background: #0F172A;
    border: 1px solid #38BDF8;
    color: #E2E8F0;
    selection-background-color: #1E293B;
    font-size: 13px;
}
QComboBox::drop-down { border: none; width: 30px; }

/* ── Table ────────────────────────────────────────────────────────────── */
#logTable {
    background: #04060A;
    border: 1px solid #1E293B;
    gridline-color: #1E293B;
    font-size: 13px;
    border-radius: 6px;
}
#logTable::item { padding: 8px 10px; }
#logTable::item:selected {
    background: rgba(2, 132, 199, 0.2);
    color: #38BDF8;
}
QHeaderView::section {
    background: #0F172A;
    color: #94A3B8;
    font-size: 11px;
    font-weight: 800;
    padding: 10px 12px;
    border: none;
    border-right: 1px solid #1E293B;
    border-bottom: 1px solid #1E293B;
    text-transform: uppercase;
}

/* ── Threat feed (raw) ────────────────────────────────────────────────── */
#threatFeed {
    background: #04060A;
    border: 1px solid #1E293B;
    border-radius: 6px;
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 13px;
    color: #4ADE80;
    padding: 10px;
}
#rawEdit {
    background: #04060A;
    border: 1px solid #1E293B;
    border-radius: 6px;
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 13px;
    color: #94A3B8;
    padding: 10px;
}

/* ── Drop zone ────────────────────────────────────────────────────────── */
#dropZone {
    background: #0F172A;
    border: 2px dashed #334155;
    border-radius: 12px;
    color: #64748B;
    font-size: 14px;
}
#dropZone[loaded="true"] {
    background: rgba(21, 128, 61, 0.1);
    border-color: rgba(74, 222, 128, 0.5);
    color: #4ADE80;
}

/* ── Stat tiles ───────────────────────────────────────────────────────── */
#statTile {
    background: #0B1120;
    border: 1px solid #1E293B;
    border-radius: 8px;
    padding: 12px 16px;
}
#statValue { font-size: 24px; font-weight: 800; color: #F8FAFC; }
#statCaption { font-size: 11px; color: #94A3B8; letter-spacing: 1.5px; font-weight: 800; }

/* ── Risk badge ───────────────────────────────────────────────────────── */
#riskBadge {
    font-size: 14px;
    font-weight: 800;
    border-radius: 8px;
    padding: 12px 20px;
    letter-spacing: 1px;
}

/* ── Live indicator ───────────────────────────────────────────────────── */
#liveDot {
    color: #4ADE80;
    font-size: 24px;
}

/* ── Scrollbar ────────────────────────────────────────────────────────── */
QScrollBar:vertical {
    background: transparent; width: 8px; border-radius: 4px;
}
QScrollBar::handle:vertical {
    background: #334155; border-radius: 4px; min-height: 40px;
}
QScrollBar::handle:vertical:hover { background: #475569; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }

QSplitter::handle { background: #1E293B; }
QSplitter::handle:hover { background: #38BDF8; }

/* ── Progress bar ─────────────────────────────────────────────────────── */
QProgressBar {
    background: #0F172A;
    border: 1px solid #1E293B;
    border-radius: 8px;
    height: 20px;
    text-align: center;
    font-size: 11px;
    color: #F8FAFC;
    font-weight: 800;
}
QProgressBar::chunk {
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
        stop:0 #0284C7, stop:1 #38BDF8);
    border-radius: 7px;
}
"""


# ── Demo log generator ────────────────────────────────────────────────────
def _make_demo_firewall_log(n=300):
    IPs = [f"192.168.{random.randint(0, 5)}.{random.randint(1, 254)}" for _ in range(8)]
    EXT = [f"{random.randint(10, 220)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}" for _ in range(8)]
    lines = []
    base = datetime.datetime.now() - datetime.timedelta(hours=12)
    attacks = [
        "SELECT * FROM users; DROP TABLE users;",
        "<script>alert(1)</script>",
        "../../../etc/passwd",
        "cmd.exe /c whoami",
    ]
    for i in range(n):
        ts = (base + datetime.timedelta(minutes=i * 2.4)).strftime("%Y-%m-%d %H:%M:%S")
        src = random.choice(EXT if random.random() < 0.4 else IPs)
        dst = random.choice(IPs)
        port = random.choice([22, 80, 443, 3389, 8080, 3306, 21, 25, 53, 445])
        proto = random.choice(["TCP", "UDP", "ICMP"])
        action = random.choices(["ACCEPT", "DROP", "REJECT"], weights=[55, 35, 10])[0]
        extra = ""
        if random.random() < 0.08:
            extra = " " + random.choice(attacks)
        lines.append(f"{ts} SRC={src} DST={dst} DPT={port} PROTO={proto} {action}{extra}")
    return "\n".join(lines)


# ── Drop Zone widget ───────────────────────────────────────────────────────
class DropZone(QLabel):
    file_dropped = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("dropZone")
        self.setAcceptDrops(True)
        self._reset_text()
        self.setAlignment(Qt.AlignCenter)
        self.setMinimumHeight(90)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

    def _reset_text(self):
        self.setText(
            "📂  DRAG & DROP LOG FILE HERE\n"
            "Firewall · Apache/Nginx · Syslog · Windows Event · Database"
        )
        self.setProperty("loaded", "false")
        self.style().unpolish(self)
        self.style().polish(self)

    def dragEnterEvent(self, e: QDragEnterEvent):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()
            self.setStyleSheet(
                "background:#0D1830; border:2px dashed #00BFFF; "
                "border-radius:10px; color:#00BFFF; font-size:13px;"
            )

    def dragLeaveEvent(self, e):
        self.setStyleSheet("")
        self.style().unpolish(self); self.style().polish(self)

    def dropEvent(self, e: QDropEvent):
        urls = e.mimeData().urls()
        if urls:
            self.file_dropped.emit(urls[0].toLocalFile())
        self.dragLeaveEvent(e)

    def set_loaded(self, filename, size_str):
        self.setText(f"✓  {filename}  [{size_str}]\nClick Analyze or enable Live Watch")
        self.setProperty("loaded", "true")
        self.style().unpolish(self); self.style().polish(self)


# ── Chart canvas ───────────────────────────────────────────────────────────
if MATPLOTLIB_OK:
    class ChartCanvas(FigureCanvas):
        def __init__(self, parent=None):
            self.fig = Figure(facecolor="#07090F", tight_layout=True)
            super().__init__(self.fig)
            self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
else:
    class ChartCanvas(QFrame):
        def __init__(self, parent=None):
            super().__init__(parent)
            lbl = QLabel("Install matplotlib:\n  pip install matplotlib", self)
            lbl.setAlignment(Qt.AlignCenter)
            lbl.setStyleSheet("color:#FFB800; font-size:11px;")
        
        def draw(self): pass


# ── High-performance streaming parse worker ────────────────────────────────
CHUNK_SIZE = 5_000   # lines per progress emission
DISPLAY_CAP = 50_000  # max rows shown in table (performance)


class StreamingParseWorker(QThread):
    """Parses logs in chunks, emitting progress and partial results."""
    progress    = pyqtSignal(int, int, int)   # done_lines, total_lines, pct
    chunk_ready = pyqtSignal(list)            # partial record list
    done        = pyqtSignal(list, dict)      # all records, risk

    def __init__(self, raw_text: str, log_type: str):
        super().__init__()
        self.raw_text = raw_text
        self.log_type = log_type
        self._abort   = False

    def abort(self):
        self._abort = True

    def run(self):
        import time as _time
        lines      = self.raw_text.splitlines()
        total      = len(lines)
        all_recs   = []
        done       = 0

        # Route to correct sub-parser by re-joining chunks
        lt = self.log_type

        # Windows block-format: needs the full text (blocks span many lines)
        if lt in ("windows_evtx", "windows") and "Log Name:" in self.raw_text:
            records = parse_log_text(self.raw_text, lt)
            self.progress.emit(total, total, 100)
            risk = calculate_risk_score(records)
            self.done.emit(records, risk)
            return

        # Windows CSV: parse full text through csv reader
        if lt == "windows_csv" or (lt == "windows" and self.raw_text.strip().startswith('"')):
            records = parse_log_text(self.raw_text, lt)
            self.progress.emit(total, total, 100)
            risk = calculate_risk_score(records)
            self.done.emit(records, risk)
            return

        # All other types: stream line-by-line in chunks
        for start in range(0, total, CHUNK_SIZE):
            if self._abort:
                break
            chunk_lines = lines[start: start + CHUNK_SIZE]
            chunk_text  = "\n".join(chunk_lines)
            chunk_recs  = parse_log_text(chunk_text, lt)
            all_recs.extend(chunk_recs)
            done = min(start + CHUNK_SIZE, total)
            pct  = int(done / max(total, 1) * 100)
            self.progress.emit(done, total, pct)
            self.chunk_ready.emit(chunk_recs)
            # Yield to Qt event loop briefly
            self.msleep(0)

        risk = calculate_risk_score(all_recs)
        self.done.emit(all_recs, risk)


# Legacy alias so existing code still works
ParseWorker = StreamingParseWorker



# ─────────────────────────────────────────────────────────────────────────────
class LogAnalyzerWidget(QWidget):
    _live_record_signal = pyqtSignal(dict)
    _live_text_signal   = pyqtSignal(str)
    _chunk_signal       = pyqtSignal(list)   # streamed partial records

    def __init__(self, parent=None):
        super().__init__(parent)
        self._records: list   = []
        self._raw_text: str   = ""
        self._log_type: str   = "generic"
        self._tailer          = None
        self._live_file: str  = ""
        self._live_count: int = 0
        self._parse_worker    = None
        self._stream_buf: list = []   # accumulates streaming records
        self._t_start: float  = 0.0
        self._build_ui()

    # ── UI Construction ───────────────────────────────────────────────────
    def _build_ui(self):
        self.setStyleSheet(ANALYZER_STYLESHEET)
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 12, 16, 12)
        root.setSpacing(10)

        # ── Top row: drop zone + controls ────────────────────────────────
        top_row = QHBoxLayout()
        top_row.setSpacing(12)

        # Drop zone
        self.drop_zone = DropZone()
        self.drop_zone.file_dropped.connect(self._load_file)
        top_row.addWidget(self.drop_zone, 2)

        # Controls panel
        ctrl = QGroupBox("INPUT & CONTROLS")
        cl = QGridLayout(ctrl)
        cl.setSpacing(8)
        cl.setContentsMargins(10, 16, 10, 10)

        # Row 0: Log type
        cl.addWidget(self._lbl("LOG TYPE"), 0, 0)
        self.log_type_combo = QComboBox()
        self.log_type_combo.addItems(LOG_TYPES)
        self.log_type_combo.currentTextChanged.connect(self._on_type_changed)
        cl.addWidget(self.log_type_combo, 0, 1, 1, 2)

        # Row 1: Browse & Demo
        browse_btn = QPushButton("📂  Browse File")
        browse_btn.clicked.connect(self._browse_file)
        demo_btn = QPushButton("🔬  Demo Data")
        demo_btn.clicked.connect(self._load_demo)
        cl.addWidget(browse_btn, 1, 0, 1, 2)
        cl.addWidget(demo_btn, 1, 2)

        # Row 2: Analyze
        self.analyze_btn = QPushButton("⚡  ANALYZE LOGS")
        self.analyze_btn.setObjectName("analyzeBtn")
        self.analyze_btn.setEnabled(False)
        self.analyze_btn.clicked.connect(self._analyze)
        cl.addWidget(self.analyze_btn, 2, 0, 1, 3)

        # Row 3: Live watch toggle
        live_row = QHBoxLayout()
        self.live_btn = QPushButton("● LIVE WATCH")
        self.live_btn.setObjectName("liveBtn")
        self.live_btn.setCheckable(True)
        self.live_btn.setEnabled(False)
        self.live_btn.toggled.connect(self._toggle_live)
        self.live_dot = QLabel("◉")
        self.live_dot.setObjectName("liveDot")
        self.live_dot.setVisible(False)
        self._live_blink_state = False
        self._blink_timer = QTimer(self)
        self._blink_timer.timeout.connect(self._blink_dot)
        live_row.addWidget(self.live_btn)
        live_row.addWidget(self.live_dot)
        cl.addLayout(live_row, 3, 0, 1, 3)

        top_row.addWidget(ctrl, 1)

        # Stats strip (right of controls)
        stats_group = QGroupBox("LIVE STATS")
        sg = QVBoxLayout(stats_group)
        sg.setSpacing(6)
        self.stat_total  = self._stat_tile("0",    "TOTAL EVENTS")
        self.stat_high   = self._stat_tile("0",    "HIGH/CRITICAL")
        self.stat_threats= self._stat_tile("0",    "THREATS FOUND")
        self.stat_risk   = self._stat_tile("—",    "RISK LEVEL")
        sg.addWidget(self.stat_total)
        sg.addWidget(self.stat_high)
        sg.addWidget(self.stat_threats)
        sg.addWidget(self.stat_risk)
        top_row.addWidget(stats_group)

        root.addLayout(top_row)

        # ── Main Tabs ─────────────────────────────────────────────────────
        self.tabs = QTabWidget()

        # Tab 1: Dashboard
        self.tabs.addTab(self._build_dashboard_tab(), "📊  Dashboard")
        # Tab 2: Event Table
        self.tabs.addTab(self._build_table_tab(), "📋  Event Table")
        # Tab 3: Threat Feed (live)
        self.tabs.addTab(self._build_threat_tab(), "🚨  Threat Feed")
        # Tab 4: Raw Log
        self.tabs.addTab(self._build_raw_tab(), "📄  Raw Log")

        root.addWidget(self.tabs, 1)

        # ── Status bar + progress ─────────────────────────────────────────
        status_row = QHBoxLayout()
        status_row.setSpacing(8)
        self.status_lbl = QLabel("READY — Load a log file, then click ⚡ Analyze Logs.")
        self.status_lbl.setStyleSheet(
            "color:#3A6A9A; font-size:12px; font-weight:bold; "
            "padding:6px 12px; background:#050810; "
            "border:1px solid #1A2A3A; border-radius:5px;"
        )
        self.parse_progress = QProgressBar()
        self.parse_progress.setValue(0)
        self.parse_progress.setFixedWidth(200)
        self.parse_progress.setFixedHeight(20)
        self.parse_progress.setFormat("%p%")
        self.parse_progress.setVisible(False)
        status_row.addWidget(self.status_lbl, 1)
        status_row.addWidget(self.parse_progress)
        root.addLayout(status_row)

        # ── Filter strip ──────────────────────────────────────────────────
        root.addWidget(self._build_filter_strip())

        # Connect live signals
        self._live_record_signal.connect(self._on_live_record)
        self._live_text_signal.connect(self._on_live_text)
        self._chunk_signal.connect(self._on_chunk)


    def _lbl(self, text):
        l = QLabel(text)
        l.setStyleSheet("color:#3A6A9A; font-size:10px; font-weight:bold; letter-spacing:1px;")
        return l

    def _stat_tile(self, value, caption):
        tile = QFrame()
        tile.setObjectName("statTile")
        lay = QVBoxLayout(tile)
        lay.setContentsMargins(8, 6, 8, 6)
        lay.setSpacing(1)
        v = QLabel(value)
        v.setObjectName("statValue")
        v.setAlignment(Qt.AlignCenter)
        c = QLabel(caption)
        c.setObjectName("statCaption")
        c.setAlignment(Qt.AlignCenter)
        lay.addWidget(v)
        lay.addWidget(c)
        tile._val = v
        return tile

    # ── Tab builders ──────────────────────────────────────────────────────
    def _build_dashboard_tab(self):
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(8)

        # Risk banner
        self.risk_banner = QLabel("Load a log file and click Analyze to see the threat dashboard.")
        self.risk_banner.setObjectName("riskBadge")
        self.risk_banner.setAlignment(Qt.AlignCenter)
        self.risk_banner.setStyleSheet(
            "background:#0A1020; border:1px solid #1A3050; color:#3A6A9A;"
            "font-size:13px; font-weight:bold; border-radius:6px; padding:10px;"
        )
        self.risk_banner.setTextFormat(Qt.RichText)
        lay.addWidget(self.risk_banner)

        if MATPLOTLIB_OK:
            chart_splitter = QSplitter(Qt.Horizontal)
            chart_splitter.setHandleWidth(2)
            self.timeline_canvas = ChartCanvas()
            self.bar_canvas      = ChartCanvas()
            self.pie_canvas      = ChartCanvas()
            chart_splitter.addWidget(self.timeline_canvas)
            chart_splitter.addWidget(self.bar_canvas)
            chart_splitter.addWidget(self.pie_canvas)
            lay.addWidget(chart_splitter, 1)
        else:
            lay.addWidget(QLabel(
                "⚠  matplotlib not installed — charts unavailable.\n"
                "Run: pip install matplotlib",
                styleSheet="color:#FFB800; font-size:12px; padding:20px;"
            ))

        return tab

    def _build_table_tab(self):
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(6, 6, 6, 6)

        self.log_table = QTableWidget()
        self.log_table.setObjectName("logTable")
        self.log_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.log_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.log_table.setAlternatingRowColors(True)
        self.log_table.setShowGrid(True)
        self.log_table.verticalHeader().setDefaultSectionSize(26)
        self.log_table.verticalHeader().setVisible(False)
        cols = ["Timestamp", "Src IP", "Dst IP", "Port", "Protocol/Method",
                "Action/Status", "Threat", "Severity", "Message"]
        self.log_table.setColumnCount(len(cols))
        self.log_table.setHorizontalHeaderLabels(cols)
        hdr = self.log_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(6, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(7, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(8, QHeaderView.Stretch)
        lay.addWidget(self.log_table)

        count_row = QHBoxLayout()
        self.table_count_lbl = QLabel("No records loaded.")
        self.table_count_lbl.setStyleSheet("color:#3A5A7A; font-size:11px;")
        export_btn = QPushButton("📤  Export CSV")
        export_btn.clicked.connect(self._export_csv)
        count_row.addWidget(self.table_count_lbl)
        count_row.addStretch()
        count_row.addWidget(export_btn)
        lay.addLayout(count_row)

        return tab

    def _build_threat_tab(self):
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.setSpacing(6)

        hdr = QHBoxLayout()
        hdr_lbl = QLabel("🚨  LIVE THREAT FEED")
        hdr_lbl.setStyleSheet(
            "color:#FF4444; font-size:13px; font-weight:bold; letter-spacing:2px;"
        )
        self.threat_count_lbl = QLabel("0 threats detected")
        self.threat_count_lbl.setStyleSheet("color:#FF8844; font-size:11px;")
        clear_btn = QPushButton("Clear")
        clear_btn.setFixedWidth(60)
        clear_btn.clicked.connect(lambda: self.threat_feed.clear())
        hdr.addWidget(hdr_lbl)
        hdr.addWidget(self.threat_count_lbl)
        hdr.addStretch()
        hdr.addWidget(clear_btn)
        lay.addLayout(hdr)

        self.threat_feed = QTextEdit()
        self.threat_feed.setObjectName("threatFeed")
        self.threat_feed.setReadOnly(True)
        self.threat_feed.setPlaceholderText(
            "Threat events will appear here during analysis or live watch...\n\n"
            "Detected threat types:\n"
            "  • SQL Injection / XSS / Path Traversal\n"
            "  • Brute Force / Port Scan / DDoS\n"
            "  • Command Injection / Privilege Escalation\n"
            "  • Ransomware / Malware indicators"
        )
        lay.addWidget(self.threat_feed)
        return tab

    def _build_raw_tab(self):
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(6, 6, 6, 6)
        self.raw_edit = QTextEdit()
        self.raw_edit.setObjectName("rawEdit")
        self.raw_edit.setReadOnly(True)
        self.raw_edit.setPlaceholderText("Raw log content will appear here...")
        lay.addWidget(self.raw_edit)
        return tab

    def _build_filter_strip(self):
        group = QGroupBox("ADVANCED FILTERS")
        row = QHBoxLayout(group)
        row.setSpacing(10)
        row.setContentsMargins(10, 16, 10, 8)

        # IP filter
        row.addWidget(self._lbl("IP:"))
        self.ip_filter = QLineEdit()
        self.ip_filter.setPlaceholderText("e.g. 192.168.1.1")
        self.ip_filter.setMaximumWidth(140)
        row.addWidget(self.ip_filter)

        # Protocol filter
        row.addWidget(self._lbl("PROTO:"))
        self.proto_filter = QComboBox()
        self.proto_filter.addItems(["All", "TCP", "UDP", "ICMP",
                                     "GET", "POST", "PUT", "DELETE"])
        self.proto_filter.setMaximumWidth(80)
        row.addWidget(self.proto_filter)

        # Severity filter
        row.addWidget(self._lbl("SEVERITY:"))
        self.severity_filter = QComboBox()
        self.severity_filter.addItems(["All", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
        self.severity_filter.setMaximumWidth(90)
        row.addWidget(self.severity_filter)

        # Threat filter
        row.addWidget(self._lbl("THREAT:"))
        self.threat_filter = QComboBox()
        self.threat_filter.addItems([
            "All", "SQL Injection", "XSS Attempt", "Path Traversal",
            "Command Injection", "Brute Force", "Port Scan",
            "DDoS", "Privilege Escalation", "Ransomware", "Malware",
        ])
        self.threat_filter.setMaximumWidth(140)
        row.addWidget(self.threat_filter)

        # Search
        row.addWidget(self._lbl("SEARCH:"))
        self.search_filter = QLineEdit()
        self.search_filter.setPlaceholderText("Keyword in any field...")
        self.search_filter.setMaximumWidth(160)
        row.addWidget(self.search_filter)

        row.addStretch()

        apply_btn = QPushButton("🔍  Apply")
        apply_btn.clicked.connect(self._apply_filters)
        clear_btn = QPushButton("✕  Clear")
        clear_btn.clicked.connect(self._clear_filters)
        report_btn = QPushButton("📋  PDF Report")
        report_btn.clicked.connect(self._generate_report)

        row.addWidget(apply_btn)
        row.addWidget(clear_btn)
        row.addWidget(report_btn)
        return group

    # ── Data loading ──────────────────────────────────────────────────────
    def _browse_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Open Log File", "",
            "Log Files (*.log *.txt *.csv *.evtx);;All Files (*)"
        )
        if path:
            self._load_file(path)

    def _load_file(self, path):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                raw = f.read()
            self._raw_text = raw
            self._live_file = path
            size_str = self._fmt_size(len(raw.encode("utf-8")))
            self.drop_zone.set_loaded(os.path.basename(path), size_str)
            self.raw_edit.setText(raw[:100_000])
            # Auto-detect type
            detected = infer_log_type(raw)
            idx = self.log_type_combo.findText(detected)
            if idx >= 0:
                self.log_type_combo.setCurrentIndex(idx)
            self.analyze_btn.setEnabled(True)
            self.live_btn.setEnabled(True)
            log_action("LOG_ANALYZER", f"Loaded: {path} ({size_str})")
        except Exception as e:
            QMessageBox.critical(self, "Load Error", str(e))

    def _load_demo(self):
        raw = _make_demo_firewall_log(300)
        self._raw_text = raw
        self._live_file = ""
        self.raw_edit.setText(raw)
        self.drop_zone.set_loaded("demo_firewall.log", self._fmt_size(len(raw.encode())))
        idx = self.log_type_combo.findText("firewall")
        if idx >= 0:
            self.log_type_combo.setCurrentIndex(idx)
        self.analyze_btn.setEnabled(True)
        self.live_btn.setEnabled(False)
        self._analyze()

    def _on_type_changed(self, t):
        if t != "Auto-Detect":
            self._log_type = t
        else:
            # Re-run auto-detect if text is loaded
            if self._raw_text:
                self._log_type = infer_log_type(self._raw_text)

    # ── Analysis ──────────────────────────────────────────────────────────
    def _analyze(self):
        if not self._raw_text:
            return

        # Stop any previous worker
        if self._parse_worker and self._parse_worker.isRunning():
            self._parse_worker.abort()
            self._parse_worker.wait()

        selected = self.log_type_combo.currentText()
        if selected == "Auto-Detect":
            lt = infer_log_type(self._raw_text)
            idx = self.log_type_combo.findText(lt)
            if idx >= 0:
                self.log_type_combo.blockSignals(True)
                self.log_type_combo.setCurrentIndex(idx)
                self.log_type_combo.blockSignals(False)
        else:
            lt = selected
        self._log_type = lt

        n_lines = self._raw_text.count("\n")
        self._stream_buf = []
        self._t_start = __import__("time").monotonic()

        self.analyze_btn.setEnabled(False)
        self.analyze_btn.setText(f"⏳  {n_lines:,} lines...")
        self.parse_progress.setValue(0)
        self.parse_progress.setVisible(True)
        self.status_lbl.setText(
            f"⏳  Parsing {n_lines:,} lines as '{lt}' …"
        )
        self.status_lbl.setStyleSheet(
            "color:#FFB800; font-size:12px; font-weight:bold; "
            "padding:6px 10px; background:#0A0800; border:1px solid #3A3010; border-radius:5px;"
        )
        # Clear results from previous run
        self.log_table.setRowCount(0)
        self.threat_feed.clear()

        self._parse_worker = StreamingParseWorker(self._raw_text, lt)
        self._parse_worker.progress.connect(self._on_stream_progress)
        self._parse_worker.chunk_ready.connect(self._chunk_signal.emit)
        self._parse_worker.done.connect(self._on_parse_done)
        self._parse_worker.start()

    def _on_stream_progress(self, done_lines: int, total_lines: int, pct: int):
        """Update progress bar and status label during streaming parse."""
        self.parse_progress.setValue(pct)
        elapsed = __import__("time").monotonic() - self._t_start
        speed = int(done_lines / elapsed) if elapsed > 0 else 0
        remaining = int((total_lines - done_lines) / speed) if speed > 0 else 0
        self.status_lbl.setText(
            f"⏳  {done_lines:,} / {total_lines:,} lines  "
            f"({pct}%)  —  {speed:,} lines/sec  "
            f"—  ETA: {remaining}s"
        )

    def _on_chunk(self, chunk_recs: list):
        """Incrementally add a parsed chunk to the table (streaming mode)."""
        self._stream_buf.extend(chunk_recs)
        # Live-update stats tile
        n = len(self._stream_buf)
        self.stat_total._val.setText(f"{n:,}")
        threats = sum(1 for r in chunk_recs if r.get("threat"))
        # Append HIGH/CRITICAL/threat rows to threat feed live
        for r in chunk_recs:
            if r.get("threat") or r.get("severity") in ("CRITICAL", "HIGH"):
                self._append_threat(r)

    def _on_parse_done(self, records, risk):
        import time as _t
        elapsed = _t.monotonic() - self._t_start
        self.analyze_btn.setEnabled(True)
        self.analyze_btn.setText("⚡  ANALYZE LOGS")
        self.parse_progress.setVisible(False)
        self._records = records

        parsed_rich   = sum(1 for r in records if r.get("timestamp") or r.get("level") or r.get("event_id"))
        threats_found = sum(1 for r in records if r.get("threat"))
        high_crit     = risk["counts"].get("HIGH", 0) + risk["counts"].get("CRITICAL", 0)
        speed         = int(len(records) / elapsed) if elapsed > 0 else 0

        self.status_lbl.setText(
            f"✓  {len(records):,} records in {elapsed:.1f}s  ({speed:,}/sec)  │  "
            f"{high_crit:,} High/Critical  │  "
            f"{threats_found:,} threats  │  "
            f"Type: {self._log_type}"
        )
        self.status_lbl.setStyleSheet(
            "color:#00FF88; font-size:12px; font-weight:bold; "
            "padding:6px 10px; background:#041508; border:1px solid #0A4020; border-radius:5px;"
        )

        self._populate_table(records)
        self._update_dashboard(records, risk)
        self._update_stats(records, risk)
        # Threat feed was live-populated during streaming; just update count
        self.threat_count_lbl.setText(f"{threats_found:,} threats detected")

        if threats_found > 0:
            self.tabs.setCurrentIndex(2)
        else:
            self.tabs.setCurrentIndex(0)

        log_action(
            "LOG_ANALYZER",
            f"Analyzed {len(records):,} records in {elapsed:.1f}s — "
            f"type={self._log_type}, risk={risk['label']}, threats={threats_found}"
        )

    # ── Table (batch renderer – fast for 100K+ rows) ─────────────────────
    def _populate_table(self, records):
        """Batch-populate the table. Caps display at DISPLAY_CAP rows for UI speed."""
        display  = records[:DISPLAY_CAP]
        capped   = len(records) > DISPLAY_CAP
        n        = len(display)

        self.log_table.setSortingEnabled(False)
        self.log_table.setUpdatesEnabled(False)   # freeze repaints
        self.log_table.clearContents()
        self.log_table.setRowCount(n)             # pre-allocate all rows at once

        bold_font = QFont()
        bold_font.setBold(True)

        for row, rec in enumerate(display):
            sev    = rec.get("severity", "INFO")
            threat = rec.get("threat", "")
            bg     = QColor(SEVERITY_BG.get(sev, "#070B12"))
            sev_fg = QColor(SEVERITY_COLORS.get(sev, "#5A8AAF"))
            msg    = rec.get("message", "") or rec.get("path", "") or rec.get("raw", "")[:80]

            vals = (
                rec.get("timestamp", rec.get("raw", "")[:19]),
                rec.get("src_ip", "—"),
                rec.get("dst_ip", "—"),
                rec.get("port", "—"),
                rec.get("protocol", rec.get("method", "—")),
                rec.get("action",   rec.get("status", "—")),
                threat or "—",
                sev,
                msg,
            )

            for col, val in enumerate(vals):
                item = QTableWidgetItem(str(val))
                item.setBackground(bg)
                if col == 7:                    # Severity column
                    item.setForeground(sev_fg)
                    item.setFont(bold_font)
                elif col == 6 and threat:       # Threat column
                    item.setForeground(QColor("#FF6644"))
                    item.setFont(bold_font)
                self.log_table.setItem(row, col, item)

        self.log_table.setUpdatesEnabled(True)    # unfreeze
        self.log_table.setSortingEnabled(True)

        caption = f"{n:,} records displayed"
        if capped:
            caption += f"  (capped at {DISPLAY_CAP:,} — {len(records):,} total parsed)"
        self.table_count_lbl.setText(caption)


    # ── Threat feed ───────────────────────────────────────────────────────
    def _populate_threat_feed(self, records):
        threats = [r for r in records if r.get("threat")]
        self.threat_count_lbl.setText(f"{len(threats)} threats detected")
        for r in threats:
            self._append_threat(r)

    def _append_threat(self, rec):
        threat = rec.get("threat", "")
        sev = rec.get("severity", "INFO")
        ts = rec.get("timestamp", datetime.datetime.now().strftime("%H:%M:%S"))
        src = rec.get("src_ip", "?")
        raw = rec.get("raw", "")[:120]
        color = SEVERITY_COLORS.get(sev, "#5A8AAF")

        self.threat_feed.append(
            f'<span style="color:{color};font-weight:bold;">⚠ [{ts}] {threat.upper()}</span>'
            f'  <span style="color:#8AAACE;">from {src}</span><br>'
            f'<span style="color:#3A5A4A; font-size:10px;">{raw}</span><br>'
        )

    # ── Dashboard charts ──────────────────────────────────────────────────
    def _update_dashboard(self, records, risk_info):
        if not records:
            return

        sev_counts  = Counter(r.get("severity", "INFO") for r in records)
        ip_counts   = Counter(r.get("src_ip", "") for r in records if r.get("src_ip"))
        timeline    = extract_timeline(records)
        threat_cnt  = sum(1 for r in records if r.get("threat"))

        sc = risk_info["score"]
        rl = risk_info["label"]
        risk_color = SEVERITY_COLORS.get(rl, "#00BFFF")

        self.risk_banner.setStyleSheet(
            f"background: #0A1020; border: 2px solid {risk_color}; color:{risk_color};"
            f"font-size:13px; font-weight:bold; border-radius:6px; padding:10px;"
        )
        self.risk_banner.setText(
            f"📊  {len(records):,} Records  │  "
            f"⚠ {sev_counts.get('HIGH',0) + sev_counts.get('CRITICAL',0)} High/Critical  │  "
            f"🚨 {threat_cnt} Threats  │  "
            f"Risk Score: <b>{sc}/100</b>  │  "
            f"Risk Level: <b style='color:{risk_color};'>{rl}</b>"
        )
        self.risk_banner.setTextFormat(Qt.RichText)

        if not MATPLOTLIB_OK:
            return

        CLR = "#07090F"
        AX_CLR = "#0A0E1A"

        # ── Timeline ────────────────────────────────────────────────────
        ax = self.timeline_canvas.fig.clear()
        ax = self.timeline_canvas.fig.add_subplot(111, facecolor=AX_CLR)
        if timeline:
            labels = list(timeline.keys())
            vals   = list(timeline.values())
            xs = list(range(len(labels)))
            ax.plot(xs, vals, color="#00BFFF", linewidth=1.5, marker="o", markersize=3)
            ax.fill_between(xs, vals, alpha=0.12, color="#00BFFF")
            ax.set_xticks(xs[::max(1, len(xs)//6)])
            ax.set_xticklabels(
                [labels[i][-5:] for i in range(0, len(labels), max(1, len(labels)//6))],
                rotation=30, fontsize=7, color="#5A7A9A"
            )
        ax.set_title("Event Timeline", color="#00BFFF", fontsize=9, pad=6)
        ax.tick_params(colors="#3A5A7A", labelsize=7)
        for sp in ax.spines.values(): sp.set_color("#0D1A26")
        ax.set_facecolor(AX_CLR)
        self.timeline_canvas.fig.patch.set_facecolor(CLR)
        self.timeline_canvas.draw()

        # ── Top IPs bar ─────────────────────────────────────────────────
        ax2 = self.bar_canvas.fig.clear()
        ax2 = self.bar_canvas.fig.add_subplot(111, facecolor=AX_CLR)
        top_ips = ip_counts.most_common(8)
        if top_ips:
            ips, cnts = zip(*top_ips)
            max_c = max(cnts)
            colors = [
                "#FF4444" if c > max_c * 0.7 else
                "#FFB800" if c > max_c * 0.4 else
                "#00BFFF"
                for c in cnts
            ]
            ax2.barh(
                [ip[-12:] for ip in ips], cnts,
                color=colors, height=0.6, edgecolor="none"
            )
            for i, (c, ip) in enumerate(zip(cnts, ips)):
                ax2.text(c + 0.3, i, str(c), va="center", color="#7A9AB8", fontsize=7)
        ax2.set_title("Top Source IPs", color="#00BFFF", fontsize=9, pad=6)
        ax2.tick_params(colors="#3A5A7A", labelsize=7)
        for sp in ax2.spines.values(): sp.set_color("#0D1A26")
        ax2.set_facecolor(AX_CLR)
        self.bar_canvas.fig.patch.set_facecolor(CLR)
        self.bar_canvas.draw()

        # ── Severity pie ─────────────────────────────────────────────────
        ax3 = self.pie_canvas.fig.clear()
        ax3 = self.pie_canvas.fig.add_subplot(111, facecolor=AX_CLR)
        pie_d = {k: v for k, v in sev_counts.items() if v > 0}
        if pie_d:
            pie_colors = [SEVERITY_COLORS.get(k, "#5A8AAF") for k in pie_d]
            wedges, texts, autotexts = ax3.pie(
                list(pie_d.values()),
                labels=list(pie_d.keys()),
                colors=pie_colors,
                autopct="%1.0f%%",
                textprops={"color": "#C8D8E8", "fontsize": 7},
                wedgeprops={"edgecolor": AX_CLR, "linewidth": 1.5},
                startangle=90,
            )
            for at in autotexts:
                at.set_color("#FFFFFF"); at.set_fontsize(7)
        ax3.set_title("Severity Split", color="#00BFFF", fontsize=9, pad=6)
        self.pie_canvas.fig.patch.set_facecolor(CLR)
        self.pie_canvas.draw()

    # ── Stats tiles ───────────────────────────────────────────────────────
    def _update_stats(self, records, risk):
        n = len(records)
        high = risk["counts"].get("HIGH", 0) + risk["counts"].get("CRITICAL", 0)
        threats = sum(1 for r in records if r.get("threat"))
        rl = risk["label"]
        color = SEVERITY_COLORS.get(rl, "#00BFFF")

        self.stat_total._val.setText(f"{n:,}")
        self.stat_high._val.setText(str(high))
        self.stat_high._val.setStyleSheet(
            f"font-size:22px;font-weight:bold;color:{'#FF4444' if high>0 else '#00FF88'};"
        )
        self.stat_threats._val.setText(str(threats))
        self.stat_threats._val.setStyleSheet(
            f"font-size:22px;font-weight:bold;color:{'#FF6644' if threats>0 else '#00FF88'};"
        )
        self.stat_risk._val.setText(rl)
        self.stat_risk._val.setStyleSheet(f"font-size:16px;font-weight:bold;color:{color};")

    # ── Real-time: Live Watch ─────────────────────────────────────────────
    def _toggle_live(self, checked):
        if checked:
            if not self._live_file:
                self.live_btn.setChecked(False)
                QMessageBox.warning(self, "No File", "Browse and load a file first.")
                return
            self._live_count = 0
            self._start_tail()
            self.live_btn.setText("⏹  STOP LIVE")
            self.live_dot.setVisible(True)
            self._blink_timer.start(600)
            self.tabs.setCurrentIndex(2)  # Threat feed tab
        else:
            self._stop_tail()
            self.live_btn.setText("● LIVE WATCH")
            self.live_dot.setVisible(False)
            self._blink_timer.stop()

    def _start_tail(self):
        lt = self._log_type if self._log_type != "Auto-Detect" else "generic"
        self._tailer = LogTailer(
            filepath=self._live_file,
            callback=lambda txt: self._live_text_signal.emit(txt),
            on_record=lambda rec: self._live_record_signal.emit(rec),
            poll_interval=1.0,
            log_type=lt,
        )
        self._tailer.start()
        self.threat_feed.append(
            f'<br><span style="color:#00FF88;font-weight:bold;">'
            f'▶ LIVE WATCH STARTED — {self._live_file}</span><br>'
        )

    def _stop_tail(self):
        if self._tailer:
            self._tailer.stop()
            self._tailer = None
        self.threat_feed.append(
            '<span style="color:#FFB800;font-weight:bold;">⏹  Live watch stopped.</span><br>'
        )

    def _on_live_text(self, new_text):
        # Append to raw view
        self.raw_edit.append(new_text.strip())
        self._raw_text += new_text
        # Update parser
        new_recs = parse_log_text(new_text, self._log_type)
        self._records.extend(new_recs)
        risk = calculate_risk_score(self._records)
        self._update_stats(self._records, risk)

    def _on_live_record(self, rec):
        self._live_count += 1
        sev = rec.get("severity", "INFO")
        threat = rec.get("threat", "")

        # Always add to table
        row = self.log_table.rowCount()
        self.log_table.insertRow(row)
        bg = QColor(SEVERITY_BG.get(sev, "#070B12"))
        msg = rec.get("message", "") or rec.get("raw", "")[:80]
        vals = [
            rec.get("timestamp", ""),
            rec.get("src_ip", "—"),
            rec.get("dst_ip", "—"),
            rec.get("port", "—"),
            rec.get("protocol", rec.get("method", "—")),
            rec.get("action", rec.get("status", "—")),
            threat or "—",
            sev,
            msg,
        ]
        for col, val in enumerate(vals):
            item = QTableWidgetItem(str(val))
            item.setBackground(bg)
            if col == 7:
                item.setForeground(QColor(SEVERITY_COLORS.get(sev, "#5A8AAF")))
                f = QFont(); f.setBold(True); item.setFont(f)
            self.log_table.setItem(row, col, item)
        self.log_table.scrollToBottom()
        self.table_count_lbl.setText(f"{self.log_table.rowCount():,} records")

        # Only push to threat feed for significant events
        if threat or sev in ("CRITICAL", "HIGH"):
            if not threat:
                rec["threat"] = f"Severity: {sev}"
            self._append_threat(rec)
            self.threat_feed.verticalScrollBar().setValue(
                self.threat_feed.verticalScrollBar().maximum()
            )

    def _blink_dot(self):
        self._live_blink_state = not self._live_blink_state
        self.live_dot.setStyleSheet(
            f"color: {'#00FF88' if self._live_blink_state else '#003310'}; font-size:22px;"
        )

    # ── Filters ────────────────────────────────────────────────────────────
    def _apply_filters(self):
        ip_f    = self.ip_filter.text().strip().lower()
        proto_f = self.proto_filter.currentText()
        sev_f   = self.severity_filter.currentText()
        threat_f= self.threat_filter.currentText()
        kw      = self.search_filter.text().strip().lower()

        filtered = self._records
        if ip_f:
            filtered = [r for r in filtered
                        if ip_f in r.get("src_ip", "").lower()
                        or ip_f in r.get("dst_ip", "").lower()]
        if proto_f != "All":
            filtered = [r for r in filtered
                        if r.get("protocol", r.get("method", "")).upper() == proto_f.upper()]
        if sev_f != "All":
            filtered = [r for r in filtered if r.get("severity", "") == sev_f]
        if threat_f != "All":
            filtered = [r for r in filtered if r.get("threat", "") == threat_f]
        if kw:
            filtered = [r for r in filtered if kw in r.get("raw", "").lower()]

        self._populate_table(filtered)
        risk = calculate_risk_score(filtered)
        self._update_dashboard(filtered, risk)
        self.tabs.setCurrentIndex(1)

    def _clear_filters(self):
        self.ip_filter.clear()
        self.proto_filter.setCurrentIndex(0)
        self.severity_filter.setCurrentIndex(0)
        self.threat_filter.setCurrentIndex(0)
        self.search_filter.clear()
        if self._records:
            self._populate_table(self._records)

    # ── Export CSV ────────────────────────────────────────────────────────
    def _export_csv(self):
        if not self._records:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export CSV", "log_export.csv", "CSV Files (*.csv)"
        )
        if not path:
            return
        import csv
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["timestamp", "src_ip", "dst_ip", "port",
                         "protocol", "action", "threat", "severity", "raw"])
            for r in self._records:
                w.writerow([
                    r.get("timestamp", ""), r.get("src_ip", ""),
                    r.get("dst_ip", ""), r.get("port", ""),
                    r.get("protocol", r.get("method", "")),
                    r.get("action", r.get("status", "")),
                    r.get("threat", ""), r.get("severity", ""),
                    r.get("raw", ""),
                ])
        QMessageBox.information(self, "Exported", f"CSV saved to:\n{path}")
        log_action("LOG_ANALYZER", f"CSV exported: {path}")

    # ── PDF Report ────────────────────────────────────────────────────────
    def _generate_report(self):
        if not self._records:
            QMessageBox.warning(self, "No Data", "Analyze a log file first.")
            return
        dest, _ = QFileDialog.getSaveFileName(
            self, "Save Report", "LogAnalysis_Report.pdf", "PDF Files (*.pdf)"
        )
        if not dest:
            return

        risk = calculate_risk_score(self._records)
        sev_counts = risk["counts"]
        threats = risk.get("threats", {})

        sev_rows = [["Severity", "Count", "% of Total"]]
        total = max(len(self._records), 1)
        for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            c = sev_counts.get(s, 0)
            sev_rows.append([s, str(c), f"{c/total*100:.1f}%"])

        threat_rows = [["Threat Type", "Count"]]
        for t, c in sorted(threats.items(), key=lambda x: -x[1]):
            threat_rows.append([t, str(c)])

        sample = [["#", "Timestamp", "Source IP", "Action", "Threat", "Severity"]]
        for i, r in enumerate(self._records[:40], 1):
            sample.append([
                str(i),
                r.get("timestamp", "—"),
                r.get("src_ip", "—"),
                r.get("action", r.get("status", "—")),
                r.get("threat", "—"),
                r.get("severity", "—"),
            ])

        user = get_current_user()
        generate_pdf(
            title="Log Analysis Report",
            sections=[
                {"heading": "Analysis Summary", "type": "text",
                 "content": (
                     f"Log Type   : {self._log_type}\n"
                     f"Total Recs : {len(self._records):,}\n"
                     f"Risk Score : {risk['score']}/100\n"
                     f"Risk Level : {risk['label']}\n"
                     f"Date/Time  : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                     f"Operator   : {user['full_name'] if user else 'Unknown'}"
                 )},
                {"heading": "Severity Breakdown", "type": "table", "content": sev_rows},
                {"heading": "Detected Threats", "type": "table", "content": threat_rows or [["No threats detected"]]},
                {"heading": "Sample Records (first 40)", "type": "table", "content": sample},
            ],
            output_path=dest,
            operator=user["full_name"] if user else "Unknown",
            module="Log Analyzer",
        )
        QMessageBox.information(self, "Report Saved", f"Report saved to:\n{dest}")
        log_action("LOG_ANALYZER", f"Report generated: {dest}")

    # ── Cleanup ────────────────────────────────────────────────────────────
    def closeEvent(self, event):
        self._stop_tail()
        super().closeEvent(event)

    def hideEvent(self, event):
        # Optionally keep tailing in background; we'll stop to save resources
        super().hideEvent(event)

    # ── Helper ────────────────────────────────────────────────────────────
    @staticmethod
    def _fmt_size(b: int) -> str:
        if b < 1024:       return f"{b} B"
        elif b < 1024**2:  return f"{b/1024:.1f} KB"
        elif b < 1024**3:  return f"{b/1024**2:.1f} MB"
        return f"{b/1024**3:.2f} GB"
