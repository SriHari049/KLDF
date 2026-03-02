"""KLDF OSINT Platform v3 – All 6 intelligence pillars with rich console."""
import datetime, json, re, time
from collections import Counter
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox,
    QTabWidget, QTableWidget, QTableWidgetItem, QGroupBox, QFileDialog,
    QMessageBox, QFrame, QSplitter, QHeaderView, QLineEdit, QTextEdit,
    QListWidget, QListWidgetItem, QAbstractItemView, QTreeWidget,
    QTreeWidgetItem, QSizePolicy, QProgressBar, QInputDialog, QApplication,
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtGui import QColor, QFont, QTextCursor

from core.auth import log_action, get_current_user
from core.report_engine import generate_pdf
from modules.osint.intel import (
    gather_generic_intel, INTEL_STEPS, PLATFORM_CHECK_URLS,
    PORT_NAMES, validate_ip, validate_email,
)

try:
    import matplotlib; matplotlib.use("Qt5Agg")
    from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg as FigureCanvas
    from matplotlib.figure import Figure
    import networkx as nx
    GRAPH_OK = True
except ImportError:
    GRAPH_OK = False

ENTITY_TYPES = ["IP Address","Domain","Email","Username","URL","Hash",
                "Phone","File/Metadata","Dark Web","Organization"]

RISK_COLORS = {"CRITICAL":"#FF2020","HIGH":"#FF6600","MEDIUM":"#FFB800",
               "LOW":"#00BFFF","CLEAN":"#00FF88"}
RISK_SCORE  = {"CRITICAL":90,"HIGH":70,"MEDIUM":40,"LOW":15,"CLEAN":5}

STYLE = """
QWidget{background:#04060A;color:#E2E8F0;font-family:'Inter','Segoe UI',sans-serif;font-size:13px;}
QTabWidget::pane{border:1px solid #1E293B;border-radius:6px;background:transparent;}
QTabBar::tab{background:#0B1120;color:#64748B;padding:10px 18px;border:1px solid #1E293B;
 border-bottom:1px solid #1E293B;border-top-left-radius:6px;border-top-right-radius:6px;
 font-size:12px;font-weight:600;letter-spacing:.5px;margin-right:2px;}
QTabBar::tab:selected{background:#0F172A;color:#38BDF8;border-bottom:2px solid #38BDF8;}
QTabBar::tab:hover:!selected{background:#1E293B;color:#94A3B8;}
QGroupBox{border:1px solid #1E293B;border-radius:8px;margin-top:14px;padding-top:14px;
 color:#38BDF8;font-size:12px;font-weight:800;letter-spacing:1px;background-color:rgba(15,23,42,0.3);}
QGroupBox::title{subcontrol-origin:margin;left:12px;padding:0 6px;}
QLineEdit,QTextEdit,QComboBox{background:#0F172A;border:1px solid #334155;
 border-radius:6px;color:#E2E8F0;padding:8px 12px;font-weight:500;}
QLineEdit:focus,QTextEdit:focus,QComboBox:focus{border-color:#38BDF8;background:#1E293B;}
QPushButton{background:#0F172A;border:1px solid #1E293B;border-radius:6px;
 color:#38BDF8;padding:8px 16px;font-size:13px;font-weight:600;}
QPushButton:hover{background:#1E293B;color:#E0F2FE;border-color:#38BDF8;}
QPushButton:disabled{color:#334155;border-color:#0F172A;}
#goBtn{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #0284C7,stop:1 #38BDF8);
 color:#FFF;border:none;font-size:14px;padding:10px 24px;border-radius:6px;font-weight:800;}
#goBtn:hover{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #0369A1,stop:1 #0284C7);}
QTableWidget{background:#04060A;border:1px solid #1E293B;gridline-color:#1E293B;
 color:#E2E8F0;selection-background-color:rgba(2,132,199,0.2);selection-color:#38BDF8;border-radius:6px;}
QHeaderView::section{background:#0F172A;color:#94A3B8;font-size:11px;
 font-weight:800;padding:10px 12px;border:none;text-transform:uppercase;border-bottom:1px solid #1E293B;}
QProgressBar{background:#0F172A;border:1px solid #1E293B;border-radius:8px;
 height:20px;text-align:center;font-size:11px;color:#F8FAFC;font-weight:bold;}
QProgressBar::chunk{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,
 stop:0 #0284C7,stop:1 #38BDF8);border-radius:7px;}
QSplitter::handle{background:#1E293B;}
QSplitter::handle:hover{background:#38BDF8;}
QScrollBar:vertical{background:transparent;width:8px;}
QScrollBar::handle:vertical{background:#334155;border-radius:4px;min-height:30px;}
QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical{height:0;}
"""


# ── Worker ────────────────────────────────────────────────────────────────────
class GatherWorker(QThread):
    step     = pyqtSignal(str, int)
    result   = pyqtSignal(dict)
    error    = pyqtSignal(str)
    finished = pyqtSignal()

    def __init__(self, entities):
        super().__init__()
        self.entities = entities

    def run(self):
        for idx, (etype, val) in enumerate(self.entities):
            steps = INTEL_STEPS.get(etype, ["Gathering"])
            def _cb(msg, _s=steps):
                pct = int((_s.index(msg)+1)/max(len(_s),1)*100) if msg in _s else 50
                self.step.emit(f"[{etype}] {msg}", pct)
            try:
                data = gather_generic_intel(etype, val, progress_cb=_cb)
            except Exception as e:
                data = {"entity":val,"type":etype,"risk":"LOW","tags":[],
                        "reports":0,"country":"—","asn":"—","related":[],
                        "case_id":None,"first_seen":"—","error":str(e),
                        "last_seen":datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
                        "timestamp":datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
                self.error.emit(f"{etype} '{val}': {e}")
            self.step.emit(f"✓ {etype} '{val[:30]}' complete ({idx+1}/{len(self.entities)})", 100)
            self.result.emit(data)
        self.finished.emit()


# ── Graph canvas ──────────────────────────────────────────────────────────────
if GRAPH_OK:
    class GraphCanvas(FigureCanvas):
        def __init__(self):
            self.fig = Figure(facecolor="#07090F", tight_layout=True)
            super().__init__(self.fig)
            self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        def draw_graph(self, nodes, edges):
            self.fig.clear(); ax = self.fig.add_subplot(111, facecolor="#0A0E1A")
            G = nx.DiGraph()
            for n in nodes: G.add_node(n["id"], label=n["label"], color=n["color"])
            for s,d in edges: G.add_edge(s,d)
            pos = nx.spring_layout(G, seed=42, k=2.5)
            cols   = [G.nodes[n].get("color","#00BFFF") for n in G]
            labels = {n: G.nodes[n].get("label",n)[:18] for n in G}
            nx.draw_networkx_nodes(G,pos,ax=ax,node_color=cols,node_size=900,alpha=0.9)
            nx.draw_networkx_labels(G,pos,ax=ax,labels=labels,font_color="#FFF",font_size=7)
            nx.draw_networkx_edges(G,pos,ax=ax,edge_color="#1A3A5A",arrows=True,arrowsize=15)
            ax.set_axis_off(); self.draw()
else:
    class GraphCanvas(QFrame):
        def __init__(self):
            super().__init__()
            QLabel("pip install matplotlib networkx", self).setAlignment(Qt.AlignCenter)
        def draw_graph(self, *a): pass


# ── Helpers ───────────────────────────────────────────────────────────────────
def _tile(label, color):
    f = QFrame(); f.setStyleSheet(
        f"QFrame{{background:#0A0F1E;border:1px solid {color};border-radius:8px;}}")
    lay = QVBoxLayout(f); lay.setContentsMargins(10,6,10,6); lay.setSpacing(2)
    v = QLabel("0"); v.setStyleSheet(f"color:{color};font-size:22px;font-weight:bold;")
    v.setAlignment(Qt.AlignCenter)
    c = QLabel(label); c.setStyleSheet("color:#2A4A6A;font-size:9px;letter-spacing:1.5px;")
    c.setAlignment(Qt.AlignCenter)
    lay.addWidget(v); lay.addWidget(c); f._val = v
    return f

def _hdr(txt, color="#00BFFF"):
    l = QLabel(txt)
    l.setStyleSheet(f"color:{color};font-size:10px;font-weight:bold;letter-spacing:1px;")
    return l


# ── Main Widget ───────────────────────────────────────────────────────────────
class OSINTWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._intel: list = []
        self._cases: dict = {"Default Case": []}
        self._current_case = "Default Case"
        self._worker = None
        self._t0 = 0.0
        self._autoscroll = True
        self._console_lines = 0
        self.setStyleSheet(STYLE)
        self._build_ui()

    # ── UI ────────────────────────────────────────────────────────────────────
    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(12,8,12,8); root.setSpacing(7)

        # ── Top header ───────────────────────────────────────────────────────
        hdr = QHBoxLayout()
        title = QLabel("⬡  OSINT INTELLIGENCE PLATFORM  v3")
        title.setStyleSheet("color:#00BFFF;font-size:14px;font-weight:bold;letter-spacing:2px;")
        hdr.addWidget(title); hdr.addStretch()
        hdr.addWidget(QLabel("Case:"))
        self.case_combo = QComboBox(); self.case_combo.setFixedWidth(150)
        self.case_combo.addItems(list(self._cases))
        self.case_combo.currentTextChanged.connect(lambda c: setattr(self,"_current_case",c))
        nc = QPushButton("＋ Case"); nc.clicked.connect(self._new_case)
        hdr.addWidget(self.case_combo); hdr.addWidget(nc)
        root.addLayout(hdr)

        # ── Stat tiles ───────────────────────────────────────────────────────
        sr = QHBoxLayout(); sr.setSpacing(6)
        self._tiles = {}
        for lbl, col in [("TOTAL","#00BFFF"),("CRITICAL","#FF2020"),("HIGH","#FF6600"),
                          ("THREATS","#FFB800"),("PLATFORMS","#00FF88"),("WITH GPS","#CC44FF")]:
            t = _tile(lbl, col); self._tiles[lbl] = t; sr.addWidget(t)
        root.addLayout(sr)

        # ── Search bar ───────────────────────────────────────────────────────
        sg = QGroupBox("INTELLIGENCE QUERY")
        sl = QVBoxLayout(sg); sl.setSpacing(6)

        r1 = QHBoxLayout()
        self.type_combo = QComboBox(); self.type_combo.addItems(ENTITY_TYPES)
        self.type_combo.setFixedWidth(140)
        self.type_combo.currentTextChanged.connect(self._on_type_changed)
        self.search_in = QLineEdit()
        self.search_in.setPlaceholderText("Enter target: IP / domain / email / username / hash / URL / phone / filepath / keyword ...")
        self.search_in.setStyleSheet("font-size:13px;padding:7px;")
        self.search_in.returnPressed.connect(self._do_search)
        self.go_btn = QPushButton("⚡  GATHER INTEL"); self.go_btn.setObjectName("goBtn")
        self.go_btn.setFixedHeight(40); self.go_btn.clicked.connect(self._do_search)
        r1.addWidget(self.type_combo); r1.addWidget(self.search_in,1); r1.addWidget(self.go_btn)
        sl.addLayout(r1)

        r2 = QHBoxLayout()
        self.bulk_in = QTextEdit(); self.bulk_in.setMaximumHeight(60)
        self.bulk_in.setPlaceholderText("Bulk: one target per line (same type)...")
        self.bulk_in.setVisible(False)
        btog = QPushButton("▼ Bulk"); btog.setCheckable(True)
        btog.toggled.connect(lambda on: (self.bulk_in.setVisible(on),
                                          btog.setText("▲ Bulk" if on else "▼ Bulk")))
        brun = QPushButton("Run Bulk"); brun.clicked.connect(self._do_bulk)
        r2.addWidget(btog); r2.addWidget(self.bulk_in,1); r2.addWidget(brun)
        sl.addLayout(r2)

        pr = QHBoxLayout()
        self.step_lbl = QLabel("Ready — enter a target above")
        self.step_lbl.setStyleSheet("color:#2A5A8A;font-size:11px;")
        self.prog = QProgressBar(); self.prog.setValue(0)
        self.prog.setFixedWidth(180); self.prog.setFixedHeight(14); self.prog.setVisible(False)
        pr.addWidget(self.step_lbl,1); pr.addWidget(self.prog)
        sl.addLayout(pr)
        root.addWidget(sg)

        # ── Tabs ─────────────────────────────────────────────────────────────
        self.tabs = QTabWidget()
        self.tabs.addTab(self._tab_intel(),    "🗂 Intel Data")
        self.tabs.addTab(self._tab_console(),  "⬛ Console")
        self.tabs.addTab(self._tab_socmint(),  "👤 SOCMINT")
        self.tabs.addTab(self._tab_geo(),      "🌍 Geo & Map")
        self.tabs.addTab(self._tab_risk(),     "⚠ Risk")
        self.tabs.addTab(self._tab_timeline(), "🕓 Timeline")
        self.tabs.addTab(self._tab_graph(),    "🕸 Graph")
        self.tabs.addTab(self._tab_report(),   "📋 Report")
        root.addWidget(self.tabs, 1)

    # ── Tab builders ──────────────────────────────────────────────────────────
    def _tab_intel(self):
        tab = QWidget(); lay = QVBoxLayout(tab); lay.setContentsMargins(7,7,7,7)
        fr = QHBoxLayout()
        self.flt_in = QLineEdit(); self.flt_in.setPlaceholderText("Filter ...")
        self.flt_in.textChanged.connect(self._apply_filter)
        self.risk_flt = QComboBox()
        self.risk_flt.addItems(["All","CRITICAL","HIGH","MEDIUM","LOW","CLEAN"])
        self.risk_flt.currentTextChanged.connect(self._apply_filter)
        fr.addWidget(QLabel("Filter:")); fr.addWidget(self.flt_in,1); fr.addWidget(self.risk_flt)
        lay.addLayout(fr)
        self.tbl = QTableWidget(); self.tbl.setColumnCount(10)
        self.tbl.setHorizontalHeaderLabels(
            ["Entity","Type","Risk","Country","ISP/ASN","Ports","Tags","Map","SSL","Time"])
        self.tbl.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.tbl.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tbl.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tbl.itemSelectionChanged.connect(self._on_select)
        self.tbl.setAlternatingRowColors(True)
        lay.addWidget(self.tbl,1)
        br = QHBoxLayout()
        self.rec_lbl = QLabel("0 records")
        self.rec_lbl.setStyleSheet("color:#2A5A8A;font-size:11px;")
        cb = QPushButton("🗑 Clear"); cb.clicked.connect(self._clear)
        eb = QPushButton("📤 JSON"); eb.clicked.connect(self._export_json)
        br.addWidget(self.rec_lbl); br.addStretch(); br.addWidget(cb); br.addWidget(eb)
        lay.addLayout(br)
        return tab

    def _tab_console(self):
        tab = QWidget(); lay = QVBoxLayout(tab); lay.setContentsMargins(6,6,6,6); lay.setSpacing(5)
        tb = QHBoxLayout()
        lbl = _hdr("⬛  LIVE INTELLIGENCE CONSOLE")
        self._ll = QLabel("Lines: 0")
        self._ll.setStyleSheet("color:#1A3A5A;font-size:9px;")
        pb = QPushButton("⏸ Pause"); pb.setCheckable(True); pb.setFixedWidth(75)
        pb.toggled.connect(lambda on:(setattr(self,"_autoscroll",not on),
                                       pb.setText("▶ Resume" if on else "⏸ Pause")))
        cp = QPushButton("📋 Copy"); cp.setFixedWidth(70)
        cp.clicked.connect(lambda: QApplication.clipboard().setText(self.console.toPlainText()))
        cl = QPushButton("🗑 Clear"); cl.setFixedWidth(70)
        cl.clicked.connect(self._clear_console)
        tb.addWidget(lbl); tb.addWidget(self._ll); tb.addStretch()
        tb.addWidget(pb); tb.addWidget(cp); tb.addWidget(cl)
        lay.addLayout(tb)

        sp = QSplitter(Qt.Horizontal)
        # Console
        cf = QFrame(); cf.setStyleSheet("QFrame{background:#020407;border:1px solid #0D1A2A;border-radius:4px;}")
        cl2 = QVBoxLayout(cf); cl2.setContentsMargins(4,4,4,4)
        self.console = QTextEdit(); self.console.setReadOnly(True)
        self.console.setStyleSheet(
            "QTextEdit{background:#020407;border:none;"
            "font-family:'Consolas','Courier New',monospace;font-size:11px;color:#7AAAC0;}")
        self.console.setHtml(
            "<span style='color:#1A3A5A;'>╔══════════════════════════════════════╗<br>"
            "║  KLDF OSINT CONSOLE v3 — All 6 Pillars  ║<br>"
            "╚══════════════════════════════════════╝</span><br>"
            "<span style='color:#2A4A6A;'>Awaiting target...</span>")
        cl2.addWidget(self.console); sp.addWidget(cf)
        # Detail
        df = QFrame(); df.setStyleSheet("QFrame{background:#030508;border:1px solid #0D1A2A;border-radius:4px;}")
        dl = QVBoxLayout(df); dl.setContentsMargins(4,4,4,4); dl.setSpacing(4)
        dh = QHBoxLayout(); dh.addWidget(_hdr("ENTITY PROFILE")); dh.addStretch()
        cpd = QPushButton("📋 Copy"); cpd.setFixedWidth(70)
        cpd.clicked.connect(lambda: QApplication.clipboard().setText(self.detail.toPlainText()))
        dh.addWidget(cpd); dl.addLayout(dh)
        self.detail = QTextEdit(); self.detail.setReadOnly(True)
        self.detail.setStyleSheet(
            "QTextEdit{background:#030508;border:none;"
            "font-family:'Consolas','Courier New',monospace;font-size:11px;color:#8AAAD0;}")
        dl.addWidget(self.detail)
        ti = QHBoxLayout()
        self.tag_in = QLineEdit(); self.tag_in.setPlaceholderText("Add tag ...")
        at = QPushButton("＋ Tag"); at.clicked.connect(self._add_tag)
        ti.addWidget(self.tag_in); ti.addWidget(at); dl.addLayout(ti)
        # JSON
        self.json_view = QTextEdit(); self.json_view.setReadOnly(True)
        self.json_view.setMaximumHeight(120)
        self.json_view.setStyleSheet(
            "QTextEdit{background:#020305;border:none;"
            "font-family:'Consolas',monospace;font-size:10px;color:#2A6A4A;}")
        dl.addWidget(_hdr("RAW JSON")); dl.addWidget(self.json_view)
        sp.addWidget(df); sp.setSizes([400,650])
        lay.addWidget(sp,1)
        return tab

    def _tab_socmint(self):
        tab = QWidget(); lay = QVBoxLayout(tab); lay.setContentsMargins(8,8,8,8); lay.setSpacing(6)

        # ── Header + stats row ────────────────────────────────────────────
        hdr_row = QHBoxLayout()
        hdr_row.addWidget(_hdr("👤  SOCIAL MEDIA INTELLIGENCE (SOCMINT)"))
        hdr_row.addStretch()
        self.sm_found_lbl  = QLabel("Found: 0")
        self.sm_total_lbl  = QLabel("Platforms: 0")
        self.sm_errors_lbl = QLabel("Errors: 0")
        for lbl, col in [(self.sm_found_lbl,"#00FF88"),(self.sm_total_lbl,"#00BFFF"),(self.sm_errors_lbl,"#FFB800")]:
            lbl.setStyleSheet(f"color:{col};font-size:11px;font-weight:bold;padding:2px 8px;"
                              f"background:#0A0F1E;border:1px solid {col};border-radius:4px;")
            hdr_row.addWidget(lbl)
        lay.addLayout(hdr_row)

        # ── Search + filter ───────────────────────────────────────────────
        fr = QHBoxLayout()
        fr.addWidget(QLabel("Filter:"))
        self.sm_filter = QLineEdit(); self.sm_filter.setPlaceholderText("Search platform name ...")
        self.sm_filter.textChanged.connect(self._filter_socmint)
        self.sm_status_filter = QComboBox()
        self.sm_status_filter.addItems(["All","Found","Not Found","Error"])
        self.sm_status_filter.currentTextChanged.connect(self._filter_socmint)
        fr.addWidget(self.sm_filter, 1); fr.addWidget(self.sm_status_filter)
        lay.addLayout(fr)

        # ── Platform table ────────────────────────────────────────────────
        self.socmint_tbl = QTableWidget()
        self.socmint_tbl.setColumnCount(4)
        self.socmint_tbl.setHorizontalHeaderLabels(["Platform","Status","Profile URL","Username"])
        self.socmint_tbl.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.socmint_tbl.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.socmint_tbl.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.socmint_tbl.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.socmint_tbl.setAlternatingRowColors(True)
        self.socmint_tbl.cellDoubleClicked.connect(self._socmint_open_url)
        lay.addWidget(self.socmint_tbl, 1)

        # ── Summary bar ───────────────────────────────────────────────────
        self.socmint_summary = QLabel("Run a Username search to scan 25+ platforms")
        self.socmint_summary.setStyleSheet(
            "color:#00FF88;font-size:12px;font-weight:bold;padding:5px 8px;"
            "background:#030810;border:1px solid #0D2A0D;border-radius:4px;")
        self.socmint_summary.setWordWrap(True)
        lay.addWidget(self.socmint_summary)
        return tab

    def _tab_geo(self):
        tab = QWidget(); lay = QVBoxLayout(tab); lay.setContentsMargins(8,8,8,8); lay.setSpacing(6)

        # ── Header + stats ────────────────────────────────────────────────
        hdr_row = QHBoxLayout()
        hdr_row.addWidget(_hdr("🌍  GEOLOCATION & METADATA INTELLIGENCE"))
        hdr_row.addStretch()
        self.geo_count_lbl = QLabel("Locations: 0")
        self.geo_count_lbl.setStyleSheet(
            "color:#CC44FF;font-size:11px;font-weight:bold;padding:2px 8px;"
            "background:#0A0F1E;border:1px solid #CC44FF;border-radius:4px;")
        self.geo_gps_lbl = QLabel("GPS Hits: 0")
        self.geo_gps_lbl.setStyleSheet(
            "color:#00FF88;font-size:11px;font-weight:bold;padding:2px 8px;"
            "background:#0A0F1E;border:1px solid #00FF88;border-radius:4px;")
        hdr_row.addWidget(self.geo_count_lbl); hdr_row.addWidget(self.geo_gps_lbl)
        lay.addLayout(hdr_row)

        info = QLabel(
            "IP / Domain searches auto-populate geolocation.  "
            "For GPS from images: choose 'File/Metadata' type and enter filename path.  "
            "Double-click a row to open map in browser.")
        info.setStyleSheet("color:#2A5A8A;font-size:11px;padding:4px;"); info.setWordWrap(True)
        lay.addWidget(info)

        sp = QSplitter(Qt.Vertical)

        # Location table
        geo_frm = QGroupBox("ENTITY LOCATIONS")
        gfl = QVBoxLayout(geo_frm); gfl.setContentsMargins(5,8,5,5)
        self.geo_tbl = QTableWidget(); self.geo_tbl.setColumnCount(7)
        self.geo_tbl.setHorizontalHeaderLabels(
            ["Entity","Type","Country","City","ISP","Coordinates","Map URL"])
        self.geo_tbl.horizontalHeader().setSectionResizeMode(6, QHeaderView.Stretch)
        self.geo_tbl.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.geo_tbl.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.geo_tbl.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.geo_tbl.setAlternatingRowColors(True)
        self.geo_tbl.cellDoubleClicked.connect(self._geo_open_map)
        gfl.addWidget(self.geo_tbl)
        sp.addWidget(geo_frm)

        # Map info + EXIF panel
        bot_frm = QGroupBox("MAP LINK  &  EXIF / FILE METADATA")
        bfl = QVBoxLayout(bot_frm); bfl.setContentsMargins(5,8,5,5)
        self.map_lbl = QLabel("Double-click a row above to open its map link in your browser.")
        self.map_lbl.setStyleSheet(
            "color:#3A6A9A;font-size:11px;padding:4px;"
            "background:#030810;border:1px solid #0D1A2A;border-radius:4px;")
        self.map_lbl.setWordWrap(True)
        open_map_btn = QPushButton("🗺  Open Selected Map")
        open_map_btn.clicked.connect(lambda: self._geo_open_map(
            self.geo_tbl.currentRow(), 6))
        map_row = QHBoxLayout()
        map_row.addWidget(self.map_lbl, 1); map_row.addWidget(open_map_btn)
        bfl.addLayout(map_row)
        self.exif_view = QTextEdit(); self.exif_view.setReadOnly(True)
        self.exif_view.setStyleSheet(
            "QTextEdit{background:#030508;border:none;"
            "font-family:'Consolas',monospace;font-size:10px;color:#6A9A7A;}")
        self.exif_view.setPlaceholderText(
            "EXIF metadata appears here when File/Metadata type is searched.\n"
            "Example: Make, Model, DateTimeOriginal, GPS coordinates, Software...")
        bfl.addWidget(self.exif_view)
        sp.addWidget(bot_frm)
        sp.setSizes([350, 250])
        lay.addWidget(sp, 1)
        return tab

    def _tab_risk(self):
        tab = QWidget(); lay = QVBoxLayout(tab); lay.setContentsMargins(7,7,7,7)
        cr = QHBoxLayout(); self.risk_cards = {}
        for lvl, col in RISK_COLORS.items():
            t = _tile(lvl, col); self.risk_cards[lvl] = t; cr.addWidget(t)
        lay.addLayout(cr)
        self.risk_tbl = QTableWidget(); self.risk_tbl.setColumnCount(6)
        self.risk_tbl.setHorizontalHeaderLabels(
            ["Entity","Type","Risk","Score","Open Ports","Threat Tags"])
        self.risk_tbl.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.risk_tbl.setEditTriggers(QAbstractItemView.NoEditTriggers)
        lay.addWidget(self.risk_tbl,1)
        rb = QPushButton("↻ Refresh Risk"); rb.clicked.connect(self._refresh_risk)
        lay.addWidget(rb)
        return tab

    def _tab_timeline(self):
        tab = QWidget(); lay = QVBoxLayout(tab); lay.setContentsMargins(8,8,8,8); lay.setSpacing(6)

        # ── Toolbar ───────────────────────────────────────────────────────
        tb = QHBoxLayout()
        tb.addWidget(_hdr("🕓  INTELLIGENCE TIMELINE"))
        tb.addStretch()
        self.tl_count_lbl = QLabel("Events: 0")
        self.tl_count_lbl.setStyleSheet(
            "color:#00BFFF;font-size:11px;font-weight:bold;padding:2px 8px;"
            "background:#0A0F1E;border:1px solid #00BFFF;border-radius:4px;")
        tb.addWidget(self.tl_count_lbl)
        lay.addLayout(tb)

        # ── Filter bar ────────────────────────────────────────────────────
        fr = QHBoxLayout()
        fr.addWidget(QLabel("Filter:"))
        self.tl_filter = QLineEdit(); self.tl_filter.setPlaceholderText("Search entity / type ...")
        self.tl_filter.textChanged.connect(self._filter_timeline)
        self.tl_risk_f  = QComboBox()
        self.tl_risk_f.addItems(["All Risks","CRITICAL","HIGH","MEDIUM","LOW","CLEAN"])
        self.tl_risk_f.currentTextChanged.connect(self._filter_timeline)
        self.tl_type_f  = QComboBox()
        self.tl_type_f.addItems(["All Types","IP Address","Domain","Email","Username",
                                   "URL","Hash","Phone","File/Metadata","Dark Web"])
        self.tl_type_f.currentTextChanged.connect(self._filter_timeline)
        fr.addWidget(self.tl_filter, 1)
        fr.addWidget(self.tl_risk_f)
        fr.addWidget(self.tl_type_f)
        lay.addLayout(fr)

        # ── Tree ──────────────────────────────────────────────────────────
        self.timeline = QTreeWidget()
        self.timeline.setHeaderLabels(
            ["Timestamp","Entity","Type","Country","Risk","Tags / Summary"])
        self.timeline.header().setSectionResizeMode(5, QHeaderView.Stretch)
        self.timeline.header().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.timeline.header().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.timeline.setAlternatingRowColors(True)
        self.timeline.setAnimated(True)
        self.timeline.itemClicked.connect(self._timeline_item_clicked)
        lay.addWidget(self.timeline, 1)

        # ── Bottom controls ───────────────────────────────────────────────
        br = QHBoxLayout()
        rb = QPushButton("↻ Refresh"); rb.clicked.connect(self._refresh_timeline)
        eb = QPushButton("📤 Export CSV"); eb.clicked.connect(self._export_timeline_csv)
        ea = QPushButton("Expand All"); ea.clicked.connect(self.timeline.expandAll)
        ca = QPushButton("Collapse All"); ca.clicked.connect(self.timeline.collapseAll)
        br.addWidget(rb); br.addWidget(ea); br.addWidget(ca)
        br.addStretch(); br.addWidget(eb)
        lay.addLayout(br)
        return tab

    def _tab_graph(self):
        tab = QWidget(); lay = QVBoxLayout(tab); lay.setContentsMargins(7,7,7,7)
        br = QHBoxLayout()
        rb = QPushButton("↻ Refresh Graph"); rb.clicked.connect(self._draw_graph)
        self.gs_lbl = QLabel("Run searches first, then refresh graph.")
        self.gs_lbl.setStyleSheet("color:#2A5A8A;font-size:11px;")
        br.addWidget(rb); br.addWidget(self.gs_lbl); br.addStretch()
        lay.addLayout(br)
        self.graph_canvas = GraphCanvas(); lay.addWidget(self.graph_canvas,1)
        return tab

    def _tab_report(self):
        tab = QWidget(); lay = QVBoxLayout(tab); lay.setContentsMargins(14,14,14,14); lay.setSpacing(10)
        info = QLabel("Generate a full OSINT report covering all 6 intelligence pillars.\nIncludes geo, ports, SSL, SOCMINT, EXIF and risk scores.")
        info.setWordWrap(True); info.setStyleSheet("color:#2A5A8A;font-size:12px;padding:6px;")
        lay.addWidget(info)
        pb = QPushButton("📋 Generate PDF Report"); pb.setFixedHeight(42); pb.clicked.connect(self._gen_report)
        jb = QPushButton("📤 Export JSON"); jb.clicked.connect(self._export_json)
        lay.addWidget(pb); lay.addWidget(jb); lay.addStretch()
        return tab

    # ── Search ────────────────────────────────────────────────────────────────
    def _on_type_changed(self, t):
        hints = {"IP Address":"e.g. 8.8.8.8","Domain":"e.g. example.com",
                 "Email":"e.g. admin@example.com","Username":"e.g. johndoe",
                 "URL":"e.g. https://example.com","Hash":"e.g. 5d41402abc4b (MD5/SHA)",
                 "Phone":"e.g. +919876543210","File/Metadata":"e.g. C:/path/to/image.jpg",
                 "Dark Web":"e.g. leaked credentials / breach keyword","Organization":"e.g. Acme Corp"}
        self.search_in.setPlaceholderText(hints.get(t,"Enter target ..."))

    def _do_search(self):
        v = self.search_in.text().strip()
        if not v: self.step_lbl.setText("⚠ Enter a target"); return
        self._gather([(self.type_combo.currentText(), v)])
        self.tabs.setCurrentIndex(1)

    def _do_bulk(self):
        txt = self.bulk_in.toPlainText().strip()
        if not txt: return
        t = self.type_combo.currentText()
        ents = [(t, l.strip()) for l in txt.splitlines() if l.strip()]
        self._gather(ents); self.tabs.setCurrentIndex(1)

    def _gather(self, entities):
        if self._worker and self._worker.isRunning(): self._worker.terminate()
        self._t0 = time.monotonic()
        self.go_btn.setEnabled(False); self.go_btn.setText("⏳ Running...")
        self.prog.setValue(0); self.prog.setVisible(True)
        self._worker = GatherWorker(entities)
        self._worker.step.connect(self._on_step)
        self._worker.result.connect(self._on_result)
        self._worker.error.connect(self._on_err)
        self._worker.finished.connect(self._on_done)
        self._worker.start()
        log_action("OSINT", f"Gathering {len(entities)} entities")

    def _on_step(self, msg, pct):
        self.prog.setValue(pct); self.step_lbl.setText(msg)
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        is_done = msg.startswith("✓")
        col = "#00FF88" if is_done else "#00BFFF"
        icon = "✓" if is_done else "►"
        html = (f'<span style="color:#1A3A5A;">[{ts}]</span> '
                f'<span style="color:{col};">{icon} {msg}</span>')
        self.console.append(html)
        self._console_lines += 1
        self._ll.setText(f"Lines: {self._console_lines}")
        if self._autoscroll:
            self.console.moveCursor(QTextCursor.End)

    def _on_err(self, msg):
        self.console.append(f'<span style="color:#FF3333;">⚠ ERROR: {msg}</span>')
        self._console_lines += 1

    def _on_result(self, data):
        self._intel.append(data)
        self._cases[self._current_case].append(data)
        self._add_row(data)
        self._show_detail(data)
        self._update_socmint(data)
        self._update_geo(data)
        self._update_tiles()
        self.rec_lbl.setText(f"{len(self._intel)} records")

    def _on_done(self):
        elapsed = time.monotonic() - self._t0
        self.go_btn.setEnabled(True); self.go_btn.setText("⚡  GATHER INTEL")
        self.prog.setVisible(False)
        self.step_lbl.setText(f"✓ Complete — {len(self._intel)} records in {elapsed:.1f}s")
        self.step_lbl.setStyleSheet("color:#00FF88;font-size:11px;")
        self._refresh_risk()
        self.console.append(
            f'<br><span style="color:#00FF88;font-weight:bold;">'
            f'══ SCAN COMPLETE in {elapsed:.1f}s — {len(self._intel)} total records ══</span><br>')

    # ── Table ─────────────────────────────────────────────────────────────────
    def _add_row(self, d):
        row = self.tbl.rowCount(); self.tbl.insertRow(row)
        rc = RISK_COLORS.get(d.get("risk","LOW"),"#5A8AAF")
        bold = QFont(); bold.setBold(True)
        pts = d.get("open_ports_str", d.get("open_ports","—"))
        if isinstance(pts,list): pts = ", ".join(str(p) for p in pts)
        ssl_ok = "✓" if d.get("ssl_cert",{}).get("cn") and not d.get("ssl_cert",{}).get("expired") \
                     else ("✗" if d.get("ssl_cert",{}).get("expired") else "—")
        vals = [d.get("entity","—"), d.get("type","—"), d.get("risk","—"),
                d.get("country", d.get("ip_country","—")),
                d.get("isp", d.get("ip_isp",d.get("asn","—"))),
                str(pts)[:50], ", ".join(d.get("tags",[])),
                "🗺" if d.get("map_url") else "—", ssl_ok,
                d.get("timestamp","—")]
        for col, val in enumerate(vals):
            item = QTableWidgetItem(str(val))
            if col == 2: item.setForeground(QColor(rc)); item.setFont(bold)
            self.tbl.setItem(row, col, item)

    def _apply_filter(self):
        txt  = self.flt_in.text().lower()
        risk = self.risk_flt.currentText()
        for row in range(self.tbl.rowCount()):
            e = (self.tbl.item(row,0) or QTableWidgetItem("")).text().lower()
            r = (self.tbl.item(row,2) or QTableWidgetItem("")).text()
            ok = (not txt or txt in e or txt in r.lower()) and (risk=="All" or r==risk)
            self.tbl.setRowHidden(row, not ok)

    def _on_select(self):
        rows = self.tbl.selectedItems()
        if not rows: return
        idx = rows[0].row()
        if idx < len(self._intel):
            self._show_detail(self._intel[idx])
            self.tabs.setCurrentIndex(1)

    # ── Detail panel ──────────────────────────────────────────────────────────
    def _show_detail(self, d):
        rc = RISK_COLORS.get(d.get("risk","LOW"),"#5A8AAF")
        H  = []
        def _sec(title, color="#00BFFF"):
            H.append(f'<br><b style="color:{color};font-size:12px;">── {title} ──</b>')
        def _row(k, v, vc="#B0C8E0"):
            H.append(f'<span style="color:#3A6A8A;">{k}:</span>'
                     f'  <span style="color:{vc};">{v}</span>')
        def _warn(msg):
            H.append(f'<span style="color:#FF4444;font-weight:bold;">⚠ {msg}</span>')

        _sec("ENTITY PROFILE")
        _row("Entity",    d.get("entity","—"), "#FFFFFF")
        _row("Type",      d.get("type","—"))
        _row("Risk",      d.get("risk","—"), rc)
        _row("Score",     str(d.get("risk_score","—")))
        _row("Timestamp", d.get("timestamp","—"))

        if d.get("country","—") != "—":
            _sec("GEOLOCATION", "#CC44FF")
            _row("Country", f"{d.get('country','—')} {d.get('country_code','')}")
            if d.get("city"):   _row("City",   d["city"])
            if d.get("region"): _row("Region", d["region"])
            if d.get("isp"):    _row("ISP",    d["isp"])
            if d.get("asn","—")!="—": _row("ASN", d["asn"])
            if d.get("map_url"):
                H.append(f'<span style="color:#CC44FF;">🌍 Map:</span> '
                          f'<span style="color:#7AAACE;">{d["map_url"]}</span>')

        if d.get("open_ports"):
            _sec("OPEN PORTS", "#FF9900")
            for p in d["open_ports"]:
                pn = PORT_NAMES.get(p,"")
                hr = " ⚠ HIGH RISK" if p in {22,23,3389,445,4444,5555,6379,27017,9200,2375} else ""
                bn = d.get("port_banners",{}).get(p,"")
                H.append(f'  <span style="color:#FF9900;">{p}</span>'
                          f'  <span style="color:#6A9ABE;">{pn}</span>'
                          f'  <span style="color:#FF3333;">{hr}</span>'
                          + (f'<br>    <span style="color:#2A5A3A;font-size:10px;">Banner: {bn}</span>' if bn else ""))

        ssl = d.get("ssl_cert",{})
        if ssl.get("cn"):
            _sec("SSL CERTIFICATE", "#00FF88")
            _row("CN",     ssl.get("cn","—"))
            _row("Issuer", ssl.get("issuer","—"))
            _row("Expiry", ssl.get("not_after","—"))
            if ssl.get("expired"): _warn("CERTIFICATE EXPIRED")

        if d.get("found_on"):
            _sec("SOCMINT — FOUND ON", "#00FF88")
            for p in d["found_on"]:
                url = d.get("profile_urls",{}).get(p,"")
                H.append(f'  <span style="color:#00CC66;">• {p}</span>'
                          + (f'  <span style="color:#2A5A8A;">{url}</span>' if url else ""))

        if d.get("exif"):
            _sec("EXIF METADATA", "#CC44FF")
            for k,v in list(d["exif"].items())[:15]:
                _row(k, str(v)[:80])
        if d.get("gps_lat"):
            _warn(f"GPS FOUND: {d['gps_lat']}, {d['gps_lon']}")

        if d.get("resolved_ips"):
            _sec("DNS")
            _row("IPs",   ", ".join(d["resolved_ips"]))
        if d.get("mx_records"):
            _row("MX",    ", ".join(d["mx_records"][:3]))
        if d.get("subdomains_found"):
            _row("Subs",  ", ".join(d["subdomains_found"][:6]))
        if d.get("registrar"):
            _row("Registrar", d["registrar"])
        if d.get("missing_headers"):
            _warn(f"Missing: {', '.join(d['missing_headers'])}")

        if d.get("breach_indicators"):
            _sec("BREACH INDICATORS", "#FFB800")
            for b in d["breach_indicators"]: _warn(b)
        if d.get("gravatar_url"):
            _row("Gravatar", d["gravatar_url"])

        if d.get("leak_results"):
            _sec("DARK WEB SCAN", "#FF6600")
            for lr in d["leak_results"]:
                col = "#00FF88" if "match" in lr.get("status","") else "#2A5A8A"
                H.append(f'  <span style="color:{col};">• {lr["source"]}: {lr["status"]}</span>')
            for nm,url in d.get("intel_links",{}).items():
                H.append(f'  <span style="color:#3A3A6A;">🔗 {nm}: {url}</span>')

        if d.get("hash_type"):
            _sec("HASH ANALYSIS")
            _row("Type",  d["hash_type"])
            _row("VT",    d.get("virustotal_url","—"))
            _row("MB",    d.get("malwarebazaar_url","—"))

        if d.get("line_type"):
            _sec("PHONE INTELLIGENCE", "#FF9900")
            _row("Line Type", d.get("line_type","—"))
            _row("E.164", d.get("format_e164","—"))
            _row("National", d.get("format_natl","—"))
            _row("International", d.get("format_intl","—"))
            if d.get("google_dorks"):
                H.append(f'<span style="color:#FF9900;font-weight:bold;"><br>  Google Dorks (Copy and paste in browser):</span>')
                for dork in d["google_dorks"]:
                    H.append(f'  <span style="color:#B0C8E0;font-family:monospace;">{dork}</span>')

        if d.get("tags"):
            H.append("<br>")
            tags_html = " ".join(
                f'<span style="background:#0D1A2A;color:#00BFFF;padding:2px 5px;border-radius:3px;">{t}</span>'
                for t in d["tags"])
            H.append(f'<b style="color:#2A5A8A;">Tags:</b>  {tags_html}')

        if d.get("error"):
            _warn(f"Error: {d['error']}")

        H.append('<br><span style="color:#0D1826;">' + "─"*55 + "</span>")
        self.detail.setHtml("<br>".join(H))

        # JSON viewer
        try:
            safe = {k: v for k, v in d.items()
                    if isinstance(v, (str,int,float,bool,list,dict)) or v is None}
            self.json_view.setPlainText(json.dumps(safe, indent=2, default=str)[:3000])
        except Exception:
            self.json_view.setPlainText(str(d)[:2000])

    # ── SOCMINT tab ───────────────────────────────────────────────────────────
    def _update_socmint(self, d):
        if d.get("type") != "Username": return
        self.socmint_tbl.setRowCount(0)
        found  = set(d.get("found_on", []))
        errors = set()
        for e in d.get("errors", []):
            p = e.split(":")[0].strip()
            errors.add(p)
        urls     = d.get("profile_urls", {})
        username = d.get("entity", "")
        found_n, err_n = 0, 0
        for p in sorted(PLATFORM_CHECK_URLS.keys()):
            row = self.socmint_tbl.rowCount()
            self.socmint_tbl.insertRow(row)
            is_found = p in found
            is_err   = p in errors
            if is_found:   status = "✓  FOUND";     col = QColor("#00FF88"); found_n += 1
            elif is_err:   status = "⚠  Error";     col = QColor("#FFB800"); err_n   += 1
            else:          status = "✗  Not found"; col = QColor("#2A4A6A")
            profile_url = urls.get(p, PLATFORM_CHECK_URLS[p][0].format(username))
            bold = QFont(); bold.setBold(is_found)
            for c, v in enumerate([p, status, profile_url, username]):
                item = QTableWidgetItem(str(v))
                item.setForeground(col)
                if is_found: item.setFont(bold)
                self.socmint_tbl.setItem(row, c, item)
            # Highlight found rows with a subtle background
            if is_found:
                for c in range(4):
                    it = self.socmint_tbl.item(row, c)
                    if it: it.setBackground(QColor("#0A2010"))
        self.sm_found_lbl.setText(f"Found: {found_n}")
        self.sm_total_lbl.setText(f"Platforms: {len(PLATFORM_CHECK_URLS)}")
        self.sm_errors_lbl.setText(f"Errors: {err_n}")
        self.socmint_summary.setText(
            f"{d.get('platform_summary','')}   "
            f"{'  |  '.join(found) if found else 'No profiles located'}")
        self.socmint_tbl.resizeColumnsToContents()

    def _filter_socmint(self):
        txt    = self.sm_filter.text().lower()
        status = self.sm_status_filter.currentText()
        for row in range(self.socmint_tbl.rowCount()):
            p_item = self.socmint_tbl.item(row, 0)
            s_item = self.socmint_tbl.item(row, 1)
            p_txt  = (p_item.text().lower() if p_item else "")
            s_txt  = (s_item.text()         if s_item else "")
            match_txt = (not txt) or txt in p_txt
            if status == "All":         match_st = True
            elif status == "Found":     match_st = "FOUND"     in s_txt
            elif status == "Not Found": match_st = "Not found" in s_txt
            elif status == "Error":     match_st = "Error"     in s_txt
            else:                       match_st = True
            self.socmint_tbl.setRowHidden(row, not (match_txt and match_st))

    def _socmint_open_url(self, row, col):
        """Open profile URL in browser on double-click."""
        import webbrowser
        url_item = self.socmint_tbl.item(row, 2)
        if url_item:
            url = url_item.text()
            if url.startswith("http"):
                webbrowser.open(url)

    # ── Geo tab ───────────────────────────────────────────────────────────────
    def _update_geo(self, d):
        # Accept both numeric and string lat/lon, and GPS data from EXIF
        lat = d.get("gps_lat") or d.get("latitude") or ""
        lon = d.get("gps_lon") or d.get("longitude") or ""
        # Coerce to float if possible
        try:
            lat_f = float(lat); lon_f = float(lon)
        except (TypeError, ValueError):
            # No valid coordinates — still add row if we have country info
            lat_f = lon_f = None

        country = d.get("country", d.get("ip_country", "—"))
        city    = d.get("city", "—")
        # Only add to geo tab if we have country OR coordinates
        if country == "—" and lat_f is None:
            return

        row = self.geo_tbl.rowCount()
        self.geo_tbl.insertRow(row)
        coords   = f"{lat_f:.4f}, {lon_f:.4f}" if lat_f is not None else "—"
        map_url  = d.get("map_url", "")
        if not map_url and lat_f is not None:
            map_url = (f"https://www.openstreetmap.org/"
                       f"?mlat={lat_f}&mlon={lon_f}#map=10/{lat_f}/{lon_f}")

        is_gps = d.get("gps_lat") is not None  # True = came from EXIF GPS
        entity_txt = d.get("entity", "—")
        row_vals = [
            entity_txt,
            d.get("type", "—"),
            country,
            city,
            d.get("isp", d.get("ip_isp", "—")),
            coords,
            map_url or "—",
        ]
        for c, val in enumerate(row_vals):
            item = QTableWidgetItem(str(val))
            if c == 5: item.setForeground(QColor("#CC44FF"))   # coords purple
            if c == 6: item.setForeground(QColor("#00BFFF"))   # map url blue
            if is_gps and c == 5:                              # GPS highlight
                item.setForeground(QColor("#00FF88"))
                item.setBackground(QColor("#0A2A10"))
            self.geo_tbl.setItem(row, c, item)
        self.geo_tbl.resizeColumnToContents(0)

        # Update counters
        total = self.geo_tbl.rowCount()
        gps_n = sum(1 for r in range(total)
                    if self.geo_tbl.item(r, 6) and
                       self.geo_tbl.item(r, 6).foreground().color().name() == "#00bfff"
                       and self.geo_tbl.item(r, 5) and
                       self.geo_tbl.item(r, 5).foreground().color().name() == "#00ff88")
        gps_n_approx = sum(1 for dd in self._intel if dd.get("gps_lat") is not None)
        self.geo_count_lbl.setText(f"Locations: {total}")
        # Use the intel list to count GPS hits accurately
        self.geo_gps_lbl.setText(f"GPS Hits: {gps_n_approx}")

        # Update map label with last good URL
        if map_url and map_url != "—":
            self.map_lbl.setText(f"Latest: {entity_txt}  →  {map_url}")

        # EXIF panel
        if d.get("exif"):
            lines = []
            lines.append(f"{'='*40}")
            lines.append(f"File: {entity_txt}")
            lines.append(f"{'='*40}")
            for k, v in d["exif"].items():
                lines.append(f"{k:<28}: {str(v)[:100]}")
            if d.get("gps_lat"):
                lines.append(f"{'─'*40}")
                lines.append(f"GPS Latitude  : {d['gps_lat']}")
                lines.append(f"GPS Longitude : {d['gps_lon']}")
                if d.get("gps_alt"): lines.append(f"GPS Altitude  : {d['gps_alt']}")
                lines.append(f"Map URL       : {map_url}")
            self.exif_view.setPlainText("\n".join(lines))

    def _geo_open_map(self, row, col):
        """Open map URL in default browser."""
        import webbrowser
        url_item = self.geo_tbl.item(row, 6)
        if url_item:
            url = url_item.text()
            if url.startswith("http"):
                webbrowser.open(url)
                self.map_lbl.setText(f"Opened in browser: {url}")

    # ── Stat tiles ────────────────────────────────────────────────────────────
    def _update_tiles(self):
        n = len(self._intel)
        self._tiles["TOTAL"]._val.setText(str(n))
        self._tiles["CRITICAL"]._val.setText(str(sum(1 for d in self._intel if d.get("risk")=="CRITICAL")))
        self._tiles["HIGH"]._val.setText(str(sum(1 for d in self._intel if d.get("risk")=="HIGH")))
        self._tiles["THREATS"]._val.setText(str(sum(1 for d in self._intel if d.get("tags"))))
        self._tiles["PLATFORMS"]._val.setText(str(sum(len(d.get("found_on",[])) for d in self._intel)))
        self._tiles["WITH GPS"]._val.setText(str(sum(1 for d in self._intel if d.get("gps_lat") or d.get("latitude"))))

    # ── Risk ──────────────────────────────────────────────────────────────────
    def _refresh_risk(self):
        counts = Counter(d.get("risk","LOW") for d in self._intel)
        for lvl, lbl in self.risk_cards.items(): lbl._val.setText(str(counts.get(lvl,0)))
        self.risk_tbl.setRowCount(0)
        for d in sorted(self._intel, key=lambda x: RISK_SCORE.get(x.get("risk","LOW"),0), reverse=True):
            row = self.risk_tbl.rowCount(); self.risk_tbl.insertRow(row)
            pts = d.get("open_ports_str","—")
            if isinstance(pts,list): pts = ", ".join(str(p) for p in pts)
            col = RISK_COLORS.get(d.get("risk","LOW"),"#5A8AAF")
            for c,v in enumerate([d.get("entity","—"), d.get("type","—"), d.get("risk","—"),
                                   str(d.get("risk_score",0)), str(pts)[:50],
                                   ", ".join(d.get("tags",[]))]):
                item = QTableWidgetItem(v)
                if c==2: item.setForeground(QColor(col)); f=item.font(); f.setBold(True); item.setFont(f)
                self.risk_tbl.setItem(row,c,item)

    # ── Timeline ──────────────────────────────────────────────────────────────
    def _refresh_timeline(self):
        self.timeline.clear()
        self.tl_count_lbl.setText(f"Events: {len(self._intel)}")
        for d in sorted(self._intel, key=lambda x: x.get("timestamp",""), reverse=True):
            rc      = RISK_COLORS.get(d.get("risk","LOW"), "#5A8AAF")
            pts     = d.get("open_ports_str", d.get("open_ports", []))
            if isinstance(pts, list): pts = ", ".join(str(p) for p in pts) or "—"
            tags    = ", ".join(d.get("tags", [])[:5]) or "—"
            country = d.get("country", d.get("ip_country", "—"))

            top = QTreeWidgetItem([
                d.get("timestamp","—"),
                d.get("entity","—")[:35],
                d.get("type","—"),
                country,
                d.get("risk","—"),
                tags,
            ])
            top.setForeground(4, QColor(rc))
            f = top.font(4); f.setBold(True); top.setFont(4, f)

            # ── Child detail rows ─────────────────────────────────────────
            def _child(label, value, color="#3A5A7A"):
                c = QTreeWidgetItem(["",f"  {label}","","","",str(value)[:120]])
                c.setForeground(1, QColor(color))
                c.setForeground(5, QColor("#7AAACE"))
                return c

            top.addChild(_child("Entity",   d.get("entity","—"), "#00BFFF"))
            top.addChild(_child("Risk Score",d.get("risk_score",0), rc))
            if d.get("isp"):        top.addChild(_child("ISP",         d["isp"]))
            if d.get("asn","—")!="—": top.addChild(_child("ASN",       d["asn"]))
            if d.get("city"):       top.addChild(_child("City",        d["city"]))
            if pts and pts != "—":  top.addChild(_child("Open Ports",  pts, "#FF9900"))
            ssl = d.get("ssl_cert",{})
            if ssl.get("cn"):       top.addChild(_child("SSL CN",      ssl["cn"], "#00FF88"))
            if ssl.get("expired"): top.addChild(_child("SSL Status",   "EXPIRED", "#FF3333"))
            if d.get("found_on"):   top.addChild(_child("Found On",    ", ".join(d["found_on"]), "#00FF88"))
            if d.get("registrar"):  top.addChild(_child("Registrar",   d["registrar"]))
            if d.get("map_url"):    top.addChild(_child("Map URL",     d["map_url"], "#CC44FF"))
            if d.get("hash_type"): top.addChild(_child("Hash Type",   d["hash_type"]))
            if d.get("error"):     top.addChild(_child("Error",       d["error"], "#FF4444"))

            self.timeline.addTopLevelItem(top)
        self._filter_timeline()

    def _filter_timeline(self):
        txt  = self.tl_filter.text().lower()
        risk = self.tl_risk_f.currentText()
        typ  = self.tl_type_f.currentText()
        for i in range(self.timeline.topLevelItemCount()):
            item     = self.timeline.topLevelItem(i)
            e_txt    = item.text(1).lower()
            i_risk   = item.text(4)
            i_type   = item.text(2)
            m_txt    = (not txt)  or txt in e_txt or txt in i_type.lower()
            m_risk   = (risk == "All Risks") or i_risk == risk
            m_type   = (typ  == "All Types") or i_type == typ
            item.setHidden(not (m_txt and m_risk and m_type))

    def _timeline_item_clicked(self, item, col):
        """When user clicks a timeline row, show its detail in Console tab."""
        # If top-level item, find matching intel data and show detail
        idx = self.timeline.indexOfTopLevelItem(item)
        if idx >= 0:
            sorted_data = sorted(self._intel,
                                  key=lambda x: x.get("timestamp",""), reverse=True)
            if idx < len(sorted_data):
                self._show_detail(sorted_data[idx])
                self.tabs.setCurrentIndex(1)  # switch to Console tab

    def _export_timeline_csv(self):
        import csv
        dest = QFileDialog.getSaveFileName(
            self, "Export Timeline CSV", "timeline.csv", "CSV (*.csv)")[0]
        if not dest: return
        sorted_data = sorted(self._intel,
                              key=lambda x: x.get("timestamp",""), reverse=True)
        with open(dest, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["Timestamp","Entity","Type","Risk","Score",
                         "Country","Tags","Open Ports","Error"])
            for d in sorted_data:
                pts = d.get("open_ports_str","")
                if isinstance(pts, list): pts = ", ".join(str(p) for p in pts)
                w.writerow([d.get("timestamp",""), d.get("entity",""),
                             d.get("type",""), d.get("risk",""),
                             d.get("risk_score",0), d.get("country",""),
                             ", ".join(d.get("tags",[])), pts,
                             d.get("error","")])
        QMessageBox.information(self, "Exported", f"Timeline saved to:\n{dest}")

    # ── Graph ─────────────────────────────────────────────────────────────────
    def _draw_graph(self):
        if not self._intel: self.gs_lbl.setText("No data."); return
        nodes = [{"id":"ROOT","label":"CASE\nRoot","color":"#00BFFF"}]
        edges = []
        for d in self._intel[:25]:
            nid   = d["entity"][:22]
            nodes.append({"id":nid,"label":nid,"color":RISK_COLORS.get(d.get("risk","LOW"),"#5A8AAF")})
            edges.append(("ROOT",nid))
            for sub in d.get("subdomains_found",[])[:2]:
                nodes.append({"id":sub,"label":sub[:18],"color":"#1A3A5A"}); edges.append((nid,sub))
        self.graph_canvas.draw_graph(nodes, edges)
        self.gs_lbl.setText(f"Graph: {len(nodes)} nodes, {len(edges)} edges")

    # ── Utilities ─────────────────────────────────────────────────────────────
    def _clear_console(self):
        self.console.clear(); self._console_lines = 0; self._ll.setText("Lines: 0")

    def _add_tag(self):
        tag = self.tag_in.text().strip()
        if not tag: return
        rows = self.tbl.selectedItems()
        if rows:
            idx = rows[0].row()
            if idx < len(self._intel):
                self._intel[idx].setdefault("tags",[]).append(tag)
                self.tbl.item(idx,6).setText(", ".join(self._intel[idx]["tags"]))
        self.tag_in.clear()

    def _clear(self):
        if QMessageBox.question(self,"Clear","Remove all results?",
                                QMessageBox.Yes|QMessageBox.No)==QMessageBox.Yes:
            self._intel.clear(); self.tbl.setRowCount(0)
            self.rec_lbl.setText("0 records"); self._update_tiles()

    def _new_case(self):
        name, ok = QInputDialog.getText(self,"New Case","Case name:")
        if ok and name.strip():
            self._cases[name.strip()] = []
            self.case_combo.addItem(name.strip()); self.case_combo.setCurrentText(name.strip())

    def _export_json(self):
        if not self._intel: QMessageBox.information(self,"Empty","No data."); return
        dest = QFileDialog.getSaveFileName(self,"Export JSON","osint_intel.json","JSON (*.json)")[0]
        if dest:
            with open(dest,"w",encoding="utf-8") as f:
                json.dump(self._intel, f, indent=2, default=str)
            QMessageBox.information(self,"Saved",f"Exported to:\n{dest}")

    def _gen_report(self):
        if not self._intel: QMessageBox.warning(self,"No Data","Gather intelligence first."); return
        dest = QFileDialog.getSaveFileName(self,"Save PDF","OSINT_Report.pdf","PDF (*.pdf)")[0]
        if not dest: return
        rows = [["Entity","Type","Risk","Country","Ports","Tags"]]
        for d in self._intel:
            pts = d.get("open_ports_str","—")
            if isinstance(pts,list): pts = ", ".join(str(p) for p in pts)
            rows.append([d.get("entity","—"),d.get("type","—"),d.get("risk","—"),
                         d.get("country","—"),str(pts)[:60],", ".join(d.get("tags",[]))])
        rc = Counter(d.get("risk","—") for d in self._intel)
        user = get_current_user()
        generate_pdf(
            title=f"OSINT Report – {self._current_case}",
            sections=[
                {"heading":"Case Summary","type":"text",
                 "content":(f"Case: {self._current_case}\n"
                             f"Entities: {len(self._intel)}\n"
                             f"Risk: {dict(rc)}")},
                {"heading":"Intelligence Data","type":"table","content":rows},
            ],
            output_path=dest,
            operator=user["full_name"] if user else "Unknown",
            module="OSINT Platform v3",
        )
        QMessageBox.information(self,"Saved",f"Report saved:\n{dest}")
        log_action("OSINT",f"Report: {dest}")
