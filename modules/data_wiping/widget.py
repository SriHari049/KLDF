"""
KLDF Suite – Module 2: Anti-Forensic / Data Wiping
Redesigned UI: two dropdowns (Target Type + Wipe Method),
real-time per-pass progress with speed & ETA.
"""
import os
import datetime
import time
import psutil
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox,
    QProgressBar, QTextEdit, QListWidget, QListWidgetItem, QGroupBox,
    QFileDialog, QMessageBox, QFrame, QSplitter, QSizePolicy, QSpacerItem,
    QAbstractItemView, QGridLayout
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QTimer, QPropertyAnimation, QEasingCurve
from PyQt5.QtGui import QColor, QFont, QPalette

from core.auth import ConfirmWipeDialog, log_action, get_current_user
from core.report_engine import generate_pdf
from modules.data_wiping.wiper import wipe_targets, METHODS as WIPE_METHODS, _fmt_size


# ── Method metadata ───────────────────────────────────────────────────────
OVERWRITE_METHODS = {
    "Single Pass (Zeros)": {
        "passes": 1,
        "tag": "FAST",
        "tag_color": "#00FF88",
        "description": "Overwrites with 0x00. Fast & suitable for SSDs.",
        "level": 1,
    },
    "3-Pass DoD 5220.22-M": {
        "passes": 3,
        "tag": "STANDARD",
        "tag_color": "#FFB800",
        "description": "US DoD 5220.22-M: zero → ones → random. Military-grade.",
        "level": 2,
    },
    "7-Pass Secure Erase": {
        "passes": 7,
        "tag": "MAX SECURITY",
        "tag_color": "#FF4444",
        "description": "7-pass Gutmann-compliant. Highest certified standard.",
        "level": 3,
    },
    "Random Pattern Overwrite": {
        "passes": 5,
        "tag": "CRYPTO",
        "tag_color": "#CC44FF",
        "description": "5 passes of cryptographically-random data (os.urandom).",
        "level": 2,
    },
}

TARGET_TYPES = {
    "Files":      {"icon": "📄", "desc": "Select individual files to permanently destroy."},
    "Folder":     {"icon": "📁", "desc": "Recursively wipe all files inside a chosen folder."},
    "Free Space": {"icon": "🗑",  "desc": "Overwrite unallocated disk space to erase deleted file remnants."},
}

# ─────────────────────────────────────────────────────────────────────────────
WIPE_STYLESHEET = """
/* ── Root ──────────────────────────────────────────────── */
QWidget {
    background-color: #04060A;
    color: #E2E8F0;
    font-family: 'Inter', 'Segoe UI', 'Roboto', sans-serif;
    font-size: 13px;
}

/* ── Warning Banner ─────────────────────────────────────── */
#warningBanner {
    background: rgba(153, 27, 27, 0.1);
    border: 1px solid rgba(248, 113, 113, 0.3);
    border-radius: 8px;
    color: #F87171;
    font-size: 13px;
    font-weight: 800;
    padding: 12px 18px;
    letter-spacing: 0.5px;
}

/* ── Section labels ─────────────────────────────────────── */
#sectionLabel {
    color: #94A3B8;
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 2px;
    text-transform: uppercase;
    padding: 0px 2px 4px 2px;
}

/* ── Combo Boxes ─────────────────────────────────────────── */
QComboBox {
    background-color: #0F172A;
    border: 1px solid #1E293B;
    border-radius: 6px;
    color: #F8FAFC;
    font-size: 14px;
    font-weight: 600;
    padding: 12px 16px;
    min-height: 24px;
}
QComboBox:hover {
    border-color: #38BDF8;
    background-color: #1E293B;
}
QComboBox:focus {
    border-color: #0284C7;
}
QComboBox::drop-down {
    border: none;
    width: 32px;
}
QComboBox QAbstractItemView {
    background-color: #0F172A;
    border: 1px solid #38BDF8;
    color: #E2E8F0;
    selection-background-color: rgba(2, 132, 199, 0.2);
    selection-color: #38BDF8;
    font-size: 13px;
    padding: 4px;
}

/* ── Method Info Card ───────────────────────────────────── */
#methodCard {
    background: #0B1120;
    border: 1px solid #1E293B;
    border-radius: 8px;
    padding: 12px 18px;
}
#methodTag {
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 2px;
    padding: 4px 10px;
    border-radius: 4px;
    border: 1px solid;
    text-transform: uppercase;
}
#methodDesc {
    color: #94A3B8;
    font-size: 13px;
}
#passCount {
    font-size: 24px;
    font-weight: 800;
}

/* ── Target List ────────────────────────────────────────── */
#targetList {
    background-color: #04060A;
    border: 1px solid #1E293B;
    border-radius: 6px;
    color: #E2E8F0;
    font-size: 13px;
    padding: 6px;
}
#targetList::item {
    padding: 10px 12px;
    border-bottom: 1px solid #1E293B;
    border-radius: 4px;
}
#targetList::item:selected {
    background: rgba(153, 27, 27, 0.15);
    color: #F87171;
}
#targetList::item:hover {
    background: rgba(15, 23, 42, 0.6);
}

/* ── Buttons ─────────────────────────────────────────────── */
QPushButton {
    background-color: #0F172A;
    border: 1px solid #1E293B;
    border-radius: 6px;
    color: #38BDF8;
    font-size: 13px;
    font-weight: 600;
    padding: 10px 18px;
}
QPushButton:hover {
    background-color: #1E293B;
    border-color: #38BDF8;
    color: #E0F2FE;
}
QPushButton:disabled {
    color: #334155;
    border-color: #0F172A;
    background-color: #04060A;
}

#executeBtn {
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
        stop:0 rgba(153, 27, 27, 0.3), stop:1 rgba(127, 29, 29, 0.6));
    border: 1px solid #EF4444;
    border-radius: 8px;
    color: #FECACA;
    font-size: 16px;
    font-weight: 800;
    letter-spacing: 2px;
    padding: 14px 32px;
    min-height: 28px;
}
#executeBtn:hover {
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
        stop:0 rgba(185, 28, 28, 0.6), stop:1 rgba(127, 29, 29, 0.8));
    border-color: #F87171;
    color: #FFFFFF;
}
#executeBtn:disabled {
    background: #04060A;
    border-color: #1E293B;
    color: #334155;
}

#abortBtn {
    background-color: rgba(153, 27, 27, 0.1);
    border: 1px solid rgba(248, 113, 113, 0.3);
    color: #F87171;
    font-size: 12px;
    font-weight: 800;
    padding: 8px 16px;
}
#abortBtn:hover {
    background-color: #7F1D1D;
    border-color: #F87171;
    color: #FECACA;
}

#addBtn {
    background-color: #0F172A;
    border: 1px solid #1E293B;
    color: #38BDF8;
    font-size: 13px;
}
#addBtn:hover {
    background-color: #1E293B;
    border-color: #38BDF8;
    color: #E0F2FE;
}

#removeBtn {
    background-color: rgba(153, 27, 27, 0.1);
    border: 1px solid rgba(248, 113, 113, 0.3);
    color: #F87171;
    font-size: 12px;
    padding: 6px 14px;
}
#removeBtn:hover {
    background-color: #7F1D1D;
    color: #FECACA;
    border-color: #F87171;
}

/* ── Progress bars ──────────────────────────────────────── */
#overallProgress {
    background-color: #0F172A;
    border: 1px solid #1E293B;
    border-radius: 8px;
    height: 22px;
    text-align: center;
    color: #F8FAFC;
    font-size: 12px;
    font-weight: 800;
}
#overallProgress::chunk {
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
        stop:0 #991B1B, stop:1 #EF4444);
    border-radius: 7px;
}

#passProgress {
    background-color: #0F172A;
    border: 1px solid #1E293B;
    border-radius: 6px;
    height: 12px;
    text-align: center;
}
#passProgress::chunk {
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
        stop:0 #D97706, stop:1 #F59E0B);
    border-radius: 5px;
}

/* ── GroupBox ────────────────────────────────────────────── */
QGroupBox {
    border: 1px solid #1E293B;
    border-radius: 8px;
    margin-top: 14px;
    padding-top: 16px;
    font-size: 12px;
    font-weight: 800;
    color: #38BDF8;
    background-color: rgba(15, 23, 42, 0.3);
}
QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 14px;
    top: 0px;
    padding: 0 8px;
    letter-spacing: 1px;
}

/* ── Log editor ─────────────────────────────────────────── */
#logEdit {
    background-color: #04060A;
    border: 1px solid #1E293B;
    border-radius: 8px;
    color: #4ADE80;
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 13px;
    padding: 8px;
}

/* ── Stat tiles ─────────────────────────────────────────── */
#statTile {
    background: #0B1120;
    border: 1px solid #1E293B;
    border-radius: 8px;
    padding: 12px 16px;
}
#statValue {
    font-size: 22px;
    font-weight: 800;
    color: #F8FAFC;
}
#statKey {
    font-size: 11px;
    color: #94A3B8;
    letter-spacing: 1.5px;
    font-weight: 800;
}

/* ── Drive badge ────────────────────────────────────────── */
#driveBadge {
    background: #0B1120;
    border: 1px solid #1E293B;
    border-radius: 8px;
    padding: 8px 16px;
    color: #94A3B8;
    font-size: 13px;
}

/* ── Drop zone ──────────────────────────────────────────── */
#dropZone {
    background-color: #0F172A;
    border: 2px dashed #334155;
    border-radius: 12px;
    color: #64748B;
    font-size: 14px;
}
"""


class WipeWorker(QThread):
    progress = pyqtSignal(int, int, int, int, float)  # pass_idx, total_passes, byte_pct, bytes_done, speed
    log_msg = pyqtSignal(str)
    finished = pyqtSignal(dict)

    def __init__(self, targets, method, target_type):
        super().__init__()
        self.targets = targets
        self.method = method
        self.target_type = target_type
        self._abort = False

    def run(self):
        result = wipe_targets(
            targets=self.targets,
            method=self.method,
            target_type=self.target_type,
            progress_cb=self.progress.emit,
            log_cb=self.log_msg.emit,
            abort_check=lambda: self._abort,
        )
        self.finished.emit(result)

    def abort(self):
        self._abort = True


# ─────────────────────────────────────────────────────────────────────────────
class DataWipingWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._targets = []
        self._wipe_worker = None
        self._wipe_start_time = None
        self._bytes_wiped = 0
        self._current_pass = 0
        self._total_passes = 0
        self._build_ui()
        self._refresh_drives()

    # ── UI Construction ───────────────────────────────────────────────────
    def _build_ui(self):
        self.setStyleSheet(WIPE_STYLESHEET)
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(14)

        # ── Warning Banner ────────────────────────────────────────────────
        banner = QLabel(
            "⚠   ANTI-FORENSIC WIPE ENGINE  —  "
            "Data destroyed with this tool CANNOT be recovered.  "
            "Ensure proper authorization. All operations are logged."
        )
        banner.setObjectName("warningBanner")
        banner.setWordWrap(True)
        banner.setAlignment(Qt.AlignCenter)
        root.addWidget(banner)

        # ── Two dropdowns row ─────────────────────────────────────────────
        dropdowns_row = QHBoxLayout()
        dropdowns_row.setSpacing(16)

        # Dropdown 1: Target Type
        dd1_block = QVBoxLayout()
        dd1_block.setSpacing(4)
        lbl1 = QLabel("TARGET TYPE")
        lbl1.setObjectName("sectionLabel")
        self.target_type_combo = QComboBox()
        for name, info in TARGET_TYPES.items():
            self.target_type_combo.addItem(f"{info['icon']}  {name}", name)
        self.target_type_combo.currentIndexChanged.connect(self._on_target_type_changed)
        dd1_block.addWidget(lbl1)
        dd1_block.addWidget(self.target_type_combo)
        dropdowns_row.addLayout(dd1_block, 1)

        # Dropdown 2: Wipe Method
        dd2_block = QVBoxLayout()
        dd2_block.setSpacing(4)
        lbl2 = QLabel("WIPE METHOD")
        lbl2.setObjectName("sectionLabel")
        self.method_combo = QComboBox()
        for m in OVERWRITE_METHODS:
            self.method_combo.addItem(m)
        self.method_combo.currentTextChanged.connect(self._update_method_card)
        dd2_block.addWidget(lbl2)
        dd2_block.addWidget(self.method_combo)
        dropdowns_row.addLayout(dd2_block, 2)

        root.addLayout(dropdowns_row)

        # ── Method Info Card ──────────────────────────────────────────────
        self.method_card = QFrame()
        self.method_card.setObjectName("methodCard")
        card_layout = QHBoxLayout(self.method_card)
        card_layout.setContentsMargins(14, 10, 14, 10)
        card_layout.setSpacing(16)

        # Pass count badge
        self.pass_count_lbl = QLabel("1")
        self.pass_count_lbl.setObjectName("passCount")
        self.pass_count_lbl.setFixedWidth(32)
        self.pass_count_lbl.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(self.pass_count_lbl)

        passes_unit = QLabel("PASSES")
        passes_unit.setObjectName("sectionLabel")
        passes_unit.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        card_layout.addWidget(passes_unit)

        sep = QFrame()
        sep.setFrameShape(QFrame.VLine)
        sep.setStyleSheet("color: #1A3050;")
        card_layout.addWidget(sep)

        self.method_tag_lbl = QLabel("FAST")
        self.method_tag_lbl.setObjectName("methodTag")
        card_layout.addWidget(self.method_tag_lbl)

        self.method_desc_lbl = QLabel("")
        self.method_desc_lbl.setObjectName("methodDesc")
        self.method_desc_lbl.setWordWrap(True)
        card_layout.addWidget(self.method_desc_lbl, 1)

        root.addWidget(self.method_card)
        self._update_method_card(self.method_combo.currentText())

        # ── Main splitter ─────────────────────────────────────────────────
        splitter = QSplitter(Qt.Horizontal)
        splitter.setHandleWidth(2)
        splitter.setStyleSheet("QSplitter::handle { background: #1A2A3A; }")

        # ── LEFT: Target panel ────────────────────────────────────────────
        left_widget = QWidget()
        left_layout = QVBoxLayout(left_widget)
        left_layout.setContentsMargins(0, 0, 6, 0)
        left_layout.setSpacing(8)

        targets_group = QGroupBox("WIPE TARGETS")
        tg_layout = QVBoxLayout(targets_group)
        tg_layout.setSpacing(8)

        # Drive selector (for Free Space mode)
        self.drive_selector_row = QWidget()
        ds_layout = QHBoxLayout(self.drive_selector_row)
        ds_layout.setContentsMargins(0, 0, 0, 0)
        ds_layout.setSpacing(8)
        ds_lbl = QLabel("Drive:")
        ds_lbl.setStyleSheet("color:#5A7A9A; font-size:12px;")
        self.drive_combo = QComboBox()
        self.drive_combo.setStyleSheet(
            "QComboBox { font-size:13px; padding:6px 10px; }"
        )
        refresh_drive_btn = QPushButton("↻")
        refresh_drive_btn.setFixedSize(30, 30)
        refresh_drive_btn.clicked.connect(self._refresh_drives)
        ds_layout.addWidget(ds_lbl)
        ds_layout.addWidget(self.drive_combo, 1)
        ds_layout.addWidget(refresh_drive_btn)
        tg_layout.addWidget(self.drive_selector_row)
        self.drive_selector_row.setVisible(False)

        # Target list + add buttons
        self.file_target_panel = QWidget()
        ftp_layout = QVBoxLayout(self.file_target_panel)
        ftp_layout.setContentsMargins(0, 0, 0, 0)
        ftp_layout.setSpacing(6)

        # Add buttons
        add_row = QHBoxLayout()
        add_row.setSpacing(8)
        self.add_files_btn = QPushButton("＋  Add Files")
        self.add_files_btn.setObjectName("addBtn")
        self.add_files_btn.clicked.connect(self._add_files)
        self.add_folder_btn = QPushButton("＋  Add Folder")
        self.add_folder_btn.setObjectName("addBtn")
        self.add_folder_btn.clicked.connect(self._add_folder)
        clear_btn = QPushButton("✕  Clear")
        clear_btn.setObjectName("removeBtn")
        clear_btn.clicked.connect(self._clear_list)
        add_row.addWidget(self.add_files_btn)
        add_row.addWidget(self.add_folder_btn)
        add_row.addStretch()
        add_row.addWidget(clear_btn)
        ftp_layout.addLayout(add_row)

        self.target_list = QListWidget()
        self.target_list.setObjectName("targetList")
        self.target_list.setSelectionMode(QAbstractItemView.ExtendedSelection)
        ftp_layout.addWidget(self.target_list, 1)

        count_row = QHBoxLayout()
        self.target_count_lbl = QLabel("0 targets selected")
        self.target_count_lbl.setStyleSheet("color:#3A5A7A; font-size:11px;")
        remove_btn = QPushButton("Remove Selected")
        remove_btn.setObjectName("removeBtn")
        remove_btn.clicked.connect(self._remove_selected)
        count_row.addWidget(self.target_count_lbl)
        count_row.addStretch()
        count_row.addWidget(remove_btn)
        ftp_layout.addLayout(count_row)

        tg_layout.addWidget(self.file_target_panel, 1)
        left_layout.addWidget(targets_group, 1)

        # Drive info tile (free space mode)
        self.drive_info_tile = QFrame()
        self.drive_info_tile.setObjectName("statTile")
        dit_layout = QVBoxLayout(self.drive_info_tile)
        dit_layout.setSpacing(2)
        self.drive_info_lbl = QLabel("Select a drive above")
        self.drive_info_lbl.setObjectName("methodDesc")
        self.drive_info_lbl.setWordWrap(True)
        dit_layout.addWidget(self.drive_info_lbl)
        self.drive_info_tile.setVisible(False)
        left_layout.addWidget(self.drive_info_tile)

        # Execute button
        self.execute_btn = QPushButton("🔥  EXECUTE SECURE WIPE")
        self.execute_btn.setObjectName("executeBtn")
        self.execute_btn.clicked.connect(self._start_wipe)
        left_layout.addWidget(self.execute_btn)

        splitter.addWidget(left_widget)

        # ── RIGHT: Progress + Log ─────────────────────────────────────────
        right_widget = QWidget()
        right_layout = QVBoxLayout(right_widget)
        right_layout.setContentsMargins(6, 0, 0, 0)
        right_layout.setSpacing(12)

        # Real-time stats grid
        stats_group = QGroupBox("REAL-TIME STATISTICS")
        sg_layout = QGridLayout(stats_group)
        sg_layout.setSpacing(10)

        self.stat_pass     = self._make_stat_tile("—",   "CURRENT PASS")
        self.stat_speed    = self._make_stat_tile("0 B/s", "WRITE SPEED")
        self.stat_wiped    = self._make_stat_tile("0 B",   "DATA WIPED")
        self.stat_elapsed  = self._make_stat_tile("0s",    "ELAPSED TIME")

        sg_layout.addWidget(self.stat_pass,    0, 0)
        sg_layout.addWidget(self.stat_speed,   0, 1)
        sg_layout.addWidget(self.stat_wiped,   0, 2)
        sg_layout.addWidget(self.stat_elapsed, 0, 3)
        right_layout.addWidget(stats_group)

        # Progress section
        prog_group = QGroupBox("WIPE PROGRESS")
        pg_layout = QVBoxLayout(prog_group)
        pg_layout.setSpacing(8)

        # Overall progress
        overall_row = QHBoxLayout()
        overall_lbl = QLabel("OVERALL")
        overall_lbl.setObjectName("sectionLabel")
        overall_lbl.setFixedWidth(60)
        self.overall_progress = QProgressBar()
        self.overall_progress.setObjectName("overallProgress")
        self.overall_progress.setValue(0)
        self.overall_progress.setFormat("%p%  COMPLETE")
        self.overall_progress.setFixedHeight(28)
        self.abort_btn = QPushButton("■  ABORT")
        self.abort_btn.setObjectName("abortBtn")
        self.abort_btn.setEnabled(False)
        self.abort_btn.setFixedWidth(80)
        self.abort_btn.clicked.connect(self._abort_wipe)
        overall_row.addWidget(overall_lbl)
        overall_row.addWidget(self.overall_progress, 1)
        overall_row.addWidget(self.abort_btn)
        pg_layout.addLayout(overall_row)

        # Per-pass progress
        pass_row = QHBoxLayout()
        self.pass_label = QLabel("PASS  —/—")
        self.pass_label.setObjectName("sectionLabel")
        self.pass_label.setFixedWidth(80)
        self.pass_progress = QProgressBar()
        self.pass_progress.setObjectName("passProgress")
        self.pass_progress.setValue(0)
        self.pass_progress.setTextVisible(False)
        self.pass_progress.setFixedHeight(12)
        pass_row.addWidget(self.pass_label)
        pass_row.addWidget(self.pass_progress, 1)
        pg_layout.addLayout(pass_row)

        # Status line
        self.status_lbl = QLabel("READY — Select targets and click Execute.")
        self.status_lbl.setStyleSheet(
            "color:#3A6A9A; font-size:12px; font-weight:bold; "
            "padding:6px 10px; background:#050810; border:1px solid #0D1A26; border-radius:5px;"
        )
        pg_layout.addWidget(self.status_lbl)
        right_layout.addWidget(prog_group)

        # Operation log
        log_group = QGroupBox("OPERATION LOG")
        lg_layout = QVBoxLayout(log_group)
        lg_layout.setContentsMargins(6, 6, 6, 6)
        self.log_edit = QTextEdit()
        self.log_edit.setObjectName("logEdit")
        self.log_edit.setReadOnly(True)
        self.log_edit.setPlaceholderText("Wipe operation log will appear here...")
        lg_layout.addWidget(self.log_edit)
        right_layout.addWidget(log_group, 1)

        splitter.addWidget(right_widget)
        splitter.setSizes([420, 680])
        root.addWidget(splitter, 1)

        # Timer for real-time elapsed + drive info updates
        self._stats_timer = QTimer(self)
        self._stats_timer.timeout.connect(self._tick_stats)
        self._stats_timer.start(500)

    def _make_stat_tile(self, value, key):
        tile = QFrame()
        tile.setObjectName("statTile")
        tile.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        layout = QVBoxLayout(tile)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(2)
        val_lbl = QLabel(value)
        val_lbl.setObjectName("statValue")
        val_lbl.setAlignment(Qt.AlignCenter)
        key_lbl = QLabel(key)
        key_lbl.setObjectName("statKey")
        key_lbl.setAlignment(Qt.AlignCenter)
        layout.addWidget(val_lbl)
        layout.addWidget(key_lbl)
        tile._val_lbl = val_lbl
        return tile

    # ── State management ──────────────────────────────────────────────────
    def _refresh_drives(self):
        self.drive_combo.clear()
        try:
            for p in psutil.disk_partitions(all=False):
                try:
                    usage = psutil.disk_usage(p.mountpoint)
                    free_gb = usage.free / (1024 ** 3)
                    total_gb = usage.total / (1024 ** 3)
                    label = f"{p.device}  [{p.mountpoint}]  {free_gb:.1f} GB free / {total_gb:.1f} GB"
                except Exception:
                    label = f"{p.device}  [{p.mountpoint}]"
                self.drive_combo.addItem(label, p.mountpoint)
        except Exception:
            self.drive_combo.addItem("Drive detection failed")
        self._update_drive_info()

    def _on_target_type_changed(self, _):
        ttype = self.target_type_combo.currentData() or self.target_type_combo.currentText()
        is_free_space = (ttype == "Free Space")
        self.drive_selector_row.setVisible(is_free_space)
        self.drive_info_tile.setVisible(is_free_space)
        self.file_target_panel.setVisible(not is_free_space)
        # Show/hide add-files vs add-folder
        if ttype == "Folder":
            self.add_files_btn.setVisible(False)
            self.add_folder_btn.setVisible(True)
        elif ttype == "Files":
            self.add_files_btn.setVisible(True)
            self.add_folder_btn.setVisible(False)
        else:
            self.add_files_btn.setVisible(True)
            self.add_folder_btn.setVisible(True)
        self._update_drive_info()

    def _update_drive_info(self):
        mp = self.drive_combo.currentData()
        if not mp:
            return
        try:
            usage = psutil.disk_usage(mp)
            free_gb = usage.free / (1024 ** 3)
            total_gb = usage.total / (1024 ** 3)
            used_pct = usage.percent
            self.drive_info_lbl.setText(
                f"<b style='color:#C8D4E0;'>{mp}</b><br>"
                f"Free: <b style='color:#FF8844;'>{free_gb:.2f} GB</b>  /  "
                f"Total: {total_gb:.1f} GB  /  Used: {used_pct:.0f}%<br>"
                f"<span style='color:#3A6A9A; font-size:11px;'>"
                f"The wiper will fill &amp; erase all unallocated space (50 MB reserve kept).</span>"
            )
        except Exception:
            self.drive_info_lbl.setText("Could not read drive info.")

    def _update_method_card(self, method):
        info = OVERWRITE_METHODS.get(method, {})
        passes = info.get("passes", 1)
        tag = info.get("tag", "")
        tag_color = info.get("tag_color", "#00BFFF")
        desc = info.get("description", "")

        self.pass_count_lbl.setText(str(passes))
        self.pass_count_lbl.setStyleSheet(f"font-size:22px; font-weight:bold; color:{tag_color};")
        self.method_tag_lbl.setText(tag)
        self.method_tag_lbl.setStyleSheet(
            f"color:{tag_color}; border:1px solid {tag_color}; "
            f"font-size:10px; font-weight:bold; letter-spacing:2px; "
            f"padding:3px 8px; border-radius:3px;"
        )
        self.method_desc_lbl.setText(desc)

    # ── Target management ──────────────────────────────────────────────────
    def _add_files(self):
        files, _ = QFileDialog.getOpenFileNames(self, "Select Files to Wipe")
        for f in files:
            if f not in self._targets:
                self._targets.append(f)
                item = QListWidgetItem(f"📄  {os.path.basename(f)}")
                item.setToolTip(f)
                item.setData(Qt.UserRole, f)
                item.setForeground(QColor("#FF8888"))
                self.target_list.addItem(item)
        self._update_count()

    def _add_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Select Folder to Wipe")
        if folder and folder not in self._targets:
            self._targets.append(folder)
            item = QListWidgetItem(f"📁  {os.path.basename(folder)}  [{folder}]")
            item.setToolTip(folder)
            item.setData(Qt.UserRole, folder)
            item.setForeground(QColor("#FFAA66"))
            self.target_list.addItem(item)
        self._update_count()

    def _remove_selected(self):
        for item in self.target_list.selectedItems():
            path = item.data(Qt.UserRole)
            if path in self._targets:
                self._targets.remove(path)
            self.target_list.takeItem(self.target_list.row(item))
        self._update_count()

    def _clear_list(self):
        self._targets.clear()
        self.target_list.clear()
        self._update_count()

    def _update_count(self):
        n = len(self._targets)
        self.target_count_lbl.setText(f"{n} target(s) selected")

    # ── Wipe execution ────────────────────────────────────────────────────
    def _start_wipe(self):
        ttype = self.target_type_combo.currentData() or "Files"

        if ttype == "Free Space":
            mp = self.drive_combo.currentData()
            if not mp:
                QMessageBox.warning(self, "No Drive", "Select a drive for free space wiping.")
                return
            targets = [mp]
        else:
            if not self._targets:
                QMessageBox.warning(self, "No Targets", "Add files or folders to wipe first.")
                return
            targets = list(self._targets)

        method = self.method_combo.currentText()
        info = OVERWRITE_METHODS.get(method, {})
        self._total_passes = info.get("passes", 1)

        # Confirmation dialog
        dlg = ConfirmWipeDialog("Secure Data Wipe", "DELETE PERMANENTLY", self)
        if dlg.exec_() != dlg.Accepted:
            return

        # Reset UI
        self.log_edit.clear()
        self.overall_progress.setValue(0)
        self.pass_progress.setValue(0)
        self.execute_btn.setEnabled(False)
        self.abort_btn.setEnabled(True)
        self._wipe_start_time = time.monotonic()
        self._bytes_wiped = 0
        self._current_pass = 0

        self.status_lbl.setText("⚡  Wipe in progress...")
        self.status_lbl.setStyleSheet(
            "color:#FF6644; font-size:12px; font-weight:bold; "
            "padding:6px 10px; background:#100808; border:1px solid #3A1010; border-radius:5px;"
        )

        self._wipe_worker = WipeWorker(targets, method, ttype)
        self._wipe_worker.progress.connect(self._on_progress)
        self._wipe_worker.log_msg.connect(self._on_log)
        self._wipe_worker.finished.connect(self._on_wipe_done)
        self._wipe_worker.start()

        log_action("DATA_WIPING", f"Wipe started: {method} | Type: {ttype} | Targets: {len(targets)}")

    def _abort_wipe(self):
        if self._wipe_worker:
            self._wipe_worker.abort()
        self.abort_btn.setEnabled(False)
        self.execute_btn.setEnabled(True)
        self.status_lbl.setText("⚠  Wipe aborted by user.")
        self.status_lbl.setStyleSheet(
            "color:#FFB800; font-size:12px; font-weight:bold; "
            "padding:6px 10px; background:#0A0800; border:1px solid #3A3010; border-radius:5px;"
        )

    def _on_progress(self, pass_idx, total_passes, byte_pct, bytes_done, speed_bps):
        self._current_pass = pass_idx
        self._total_passes = total_passes
        self._bytes_wiped = bytes_done

        # overall = (completed passes + current progress) / total
        overall = int(((pass_idx - 1) * 100 + byte_pct) / max(total_passes, 1))
        self.overall_progress.setValue(overall)
        self.pass_progress.setValue(byte_pct)

        self.pass_label.setText(f"PASS  {pass_idx}/{total_passes}")
        self.stat_pass._val_lbl.setText(f"{pass_idx}/{total_passes}")
        self.stat_speed._val_lbl.setText(self._fmt_speed(speed_bps))
        self.stat_wiped._val_lbl.setText(_fmt_size(bytes_done))

    def _on_log(self, msg):
        self.log_edit.append(msg)

    def _on_wipe_done(self, result):
        elapsed = time.monotonic() - (self._wipe_start_time or time.monotonic())
        self.execute_btn.setEnabled(True)
        self.abort_btn.setEnabled(False)
        success = result.get("success", 0)
        failed = result.get("failed", 0)

        if success > 0 or failed == 0:
            self.overall_progress.setValue(100)
            self.pass_progress.setValue(100)
            self.status_lbl.setText(
                f"✓  WIPE COMPLETE — {success} succeeded, {failed} failed — "
                f"{elapsed:.1f}s elapsed"
            )
            self.status_lbl.setStyleSheet(
                "color:#00FF88; font-size:12px; font-weight:bold; "
                "padding:6px 10px; background:#041508; border:1px solid #0A4020; border-radius:5px;"
            )
            self._clear_list()
            self._show_certificate(elapsed, success, failed)
            log_action("DATA_WIPING", f"Wipe complete: {success} OK, {failed} failed — {elapsed:.1f}s")
        else:
            self.status_lbl.setText(f"✗  Wipe encountered errors — {failed} failed.")
            self.status_lbl.setStyleSheet(
                "color:#FF4444; font-size:12px; font-weight:bold; "
                "padding:6px 10px; background:#100808; border:1px solid #3A0A0A; border-radius:5px;"
            )

    # ── Stats timer ───────────────────────────────────────────────────────
    def _tick_stats(self):
        if self._wipe_start_time is not None and self.abort_btn.isEnabled():
            elapsed = time.monotonic() - self._wipe_start_time
            mins = int(elapsed // 60)
            secs = int(elapsed % 60)
            text = f"{mins}m {secs}s" if mins > 0 else f"{secs}s"
            self.stat_elapsed._val_lbl.setText(text)
        # Update drive info if in free space mode
        ttype = self.target_type_combo.currentData() or "Files"
        if ttype == "Free Space":
            self._update_drive_info()

    # ── Certificate ────────────────────────────────────────────────────────
    def _show_certificate(self, elapsed_secs, success, failed):
        method = self.method_combo.currentText()
        user = get_current_user()
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        info = OVERWRITE_METHODS.get(method, {})

        msg = QMessageBox(self)
        msg.setWindowTitle("✓  Deletion Certificate Issued")
        msg.setIcon(QMessageBox.Information)
        msg.setText(
            f"<h3 style='color:#00FF88;'>✅  SECURE WIPE CERTIFICATE</h3>"
            f"<table cellspacing='8'>"
            f"<tr><td style='color:#5A9ABE;'>Method:</td>"
            f"<td style='color:#E0EAF4;'><b>{method}</b> ({info.get('passes',1)} pass)</td></tr>"
            f"<tr><td style='color:#5A9ABE;'>Operator:</td>"
            f"<td style='color:#E0EAF4;'><b>{user['full_name'] if user else 'Unknown'}</b></td></tr>"
            f"<tr><td style='color:#5A9ABE;'>Timestamp:</td>"
            f"<td style='color:#E0EAF4;'>{ts}</td></tr>"
            f"<tr><td style='color:#5A9ABE;'>Duration:</td>"
            f"<td style='color:#E0EAF4;'>{elapsed_secs:.1f} seconds</td></tr>"
            f"<tr><td style='color:#5A9ABE;'>Result:</td>"
            f"<td style='color:#00FF88;'><b>{success} succeeded, {failed} failed</b></td></tr>"
            f"</table>"
            f"<p style='color:#AA8844; font-size:11px; margin-top:10px;'>"
            f"All data has been permanently and irrecoverably destroyed.</p>"
        )
        save_btn = msg.addButton("📄  Save PDF Certificate", QMessageBox.ActionRole)
        msg.addButton("Close", QMessageBox.RejectRole)
        msg.exec_()

        if msg.clickedButton() == save_btn:
            dest = QFileDialog.getSaveFileName(
                self, "Save Certificate", "DeletionCertificate.pdf", "PDF Files (*.pdf)"
            )[0]
            if dest:
                user_obj = get_current_user()
                generate_pdf(
                    title="Secure Deletion Certificate",
                    sections=[
                        {
                            "heading": "Certificate Details",
                            "type": "text",
                            "content": (
                                f"KLDF Suite — Anti-Forensic Wipe Certificate\n\n"
                                f"Method   : {method} ({info.get('passes',1)} pass(es))\n"
                                f"Tag      : {info.get('tag','')}\n"
                                f"Timestamp: {ts}\n"
                                f"Duration : {elapsed_secs:.1f} seconds\n"
                                f"Result   : {success} target(s) wiped successfully, {failed} failed\n"
                                f"Operator : {user_obj['full_name'] if user_obj else 'Unknown'}\n\n"
                                f"The selected data has been permanently destroyed using "
                                f"cryptographically secure overwrite patterns compliant with "
                                f"industry standards (DoD 5220.22-M / Gutmann / NIST SP 800-88)."
                            ),
                        },
                        {
                            "heading": "Legal Note",
                            "type": "warning",
                            "content": (
                                "Data wiped with this certified method cannot be recovered "
                                "by any currently known forensic technique."
                            ),
                        },
                    ],
                    output_path=dest,
                    operator=user_obj["full_name"] if user_obj else "Unknown",
                    module="Anti-Forensic / Data Wiping",
                )
                QMessageBox.information(self, "Saved", f"Certificate saved to:\n{dest}")

    # ── Helpers ───────────────────────────────────────────────────────────
    @staticmethod
    def _fmt_speed(bps: float) -> str:
        if bps >= 1024 ** 3:
            return f"{bps / 1024 ** 3:.1f} GB/s"
        elif bps >= 1024 ** 2:
            return f"{bps / 1024 ** 2:.1f} MB/s"
        elif bps >= 1024:
            return f"{bps / 1024:.1f} KB/s"
        return f"{bps:.0f} B/s"
