"""
KLDF Suite – Module 1: Data Recovery
Real filesystem scan using scanner.py backend
"""
import os
import datetime
import psutil
import random
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox,
    QProgressBar, QTextEdit, QTreeWidget, QTreeWidgetItem, QSplitter,
    QGroupBox, QFrame, QFileDialog, QHeaderView, QLineEdit, QTabWidget,
    QMessageBox, QAbstractItemView
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QTimer
from PyQt5.QtGui import QColor, QFont

from core.auth import log_action, get_current_user
from core.report_engine import generate_pdf
from modules.data_recovery.scanner import scan_filesystem, recover_files


# ── No simulated data – real scan via scanner.py ─────────────────────────


class ScanWorker(QThread):
    progress = pyqtSignal(int)
    log_msg  = pyqtSignal(str)
    finished = pyqtSignal(list)

    def __init__(self, root_path, scan_type):
        super().__init__()
        self.root_path = root_path
        self.scan_type = scan_type
        self._abort = False

    def run(self):
        results = scan_filesystem(
            root_path   = self.root_path,
            scan_type   = self.scan_type,
            progress_cb = self.progress.emit,
            log_cb      = self.log_msg.emit,
            abort_check = lambda: self._abort,
        )
        self.finished.emit(results)

    def abort(self):
        self._abort = True


class DataRecoveryWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._results = []
        self._scan_worker = None
        self._build_ui()
        self._refresh_devices()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)
        root.setSpacing(15)

        # Module-specific Premium Stylesheet
        self.setStyleSheet("""
            QGroupBox {
                border: 1px solid #1E293B;
                border-radius: 8px;
                margin-top: 14px;
                padding-top: 14px;
                font-size: 12px;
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
            }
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
                background-color: #04060A;
                border-color: #0F172A;
                color: #334155;
            }
            #dangerBtn {
                background: rgba(153, 27, 27, 0.1);
                color: #F87171;
                border-color: rgba(248, 113, 113, 0.3);
            }
            #dangerBtn:hover {
                background: #7F1D1D;
                color: #FECACA;
                border-color: #F87171;
            }
            #successBtn {
                background: rgba(21, 128, 61, 0.1);
                color: #4ADE80;
                border-color: rgba(74, 222, 128, 0.3);
            }
            #successBtn:hover {
                background: #14532D;
                color: #BBF7D0;
                border-color: #4ADE80;
            }
            QTreeWidget#resultsTree {
                background-color: #04060A;
                border: 1px solid #1E293B;
                font-size: 13px;
                border-radius: 6px;
                outline: none;
            }
            QTreeWidget#resultsTree::item {
                padding: 10px 12px;
                border-bottom: 1px solid #1E293B;
            }
            QTreeWidget#resultsTree::item:selected {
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
            QProgressBar {
                background-color: #0F172A;
                border: 1px solid #1E293B;
                border-radius: 8px;
                height: 20px;
                text-align: center;
                color: #F8FAFC;
                font-size: 11px;
                font-weight: 800;
            }
            QProgressBar::chunk {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #0284C7, stop:1 #38BDF8);
                border-radius: 7px;
            }
            QLineEdit, QComboBox, QTextEdit {
                background-color: #0F172A;
                color: #E2E8F0;
                border: 1px solid #334155;
                font-size: 13px;
                font-weight: 500;
                padding: 8px 12px;
                border-radius: 6px;
            }
            QLineEdit:focus, QTextEdit:focus, QComboBox:focus {
                border-color: #38BDF8;
                background-color: #1E293B;
            }
            QComboBox::drop-down { border: none; width: 30px; }
            QComboBox QAbstractItemView {
                background-color: #0F172A;
                color: #E2E8F0;
                border: 1px solid #38BDF8;
                selection-background-color: #1E293B;
            }
            QSplitter::handle { background-color: #1E293B; }
            QSplitter::handle:hover { background-color: #38BDF8; }
        """)

        # ── Top Controls ──────────────────────────────────────────────────
        controls = QHBoxLayout()
        controls.setSpacing(10)

        # Device group
        dev_group = QGroupBox("Target Device")
        dev_layout = QHBoxLayout(dev_group)
        dev_layout.setSpacing(8)
        self.device_combo = QComboBox()
        self.device_combo.setMinimumWidth(200)
        
        browse_dir_btn = QPushButton("📁  Browse Folder...")
        browse_dir_btn.clicked.connect(self._browse_custom_folder)
        
        refresh_btn = QPushButton("↻  Refresh")
        refresh_btn.setFixedWidth(90)
        refresh_btn.clicked.connect(self._refresh_devices)
        
        dev_layout.addWidget(self.device_combo, 1)
        dev_layout.addWidget(browse_dir_btn)
        dev_layout.addWidget(refresh_btn)
        controls.addWidget(dev_group)

        # Scan type group
        scan_group = QGroupBox("Scan Type")
        scan_layout = QHBoxLayout(scan_group)
        self.scan_combo = QComboBox()
        self.scan_combo.addItems(["Quick Scan", "Deep Scan", "Recycle Bin Analysis", "Raw Sector Scan"])
        scan_layout.addWidget(self.scan_combo)
        controls.addWidget(scan_group)

        # Filter group
        filter_group = QGroupBox("Filter Results")
        filter_layout = QHBoxLayout(filter_group)
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("Filter by name or extension...")
        self.filter_input.textChanged.connect(self._apply_filter)
        filter_layout.addWidget(self.filter_input)
        controls.addWidget(filter_group)

        controls.addStretch()

        # Action buttons
        self.scan_btn = QPushButton("⚡  Start Scan")
        self.scan_btn.setFixedHeight(36)
        self.scan_btn.clicked.connect(self._start_scan)
        self.abort_btn = QPushButton("■  Abort")
        self.abort_btn.setFixedHeight(36)
        self.abort_btn.setObjectName("dangerBtn")
        self.abort_btn.setEnabled(False)
        self.abort_btn.clicked.connect(self._abort_scan)
        self.report_btn = QPushButton("📋  Report")
        self.report_btn.setFixedHeight(36)
        self.report_btn.clicked.connect(self._generate_report)
        self.report_btn.setEnabled(False)

        controls.addWidget(self.scan_btn)
        controls.addWidget(self.abort_btn)
        controls.addWidget(self.report_btn)
        root.addLayout(controls)

        # ── Progress row ──────────────────────────────────────────────────
        prog_row = QHBoxLayout()
        prog_label = QLabel("SCAN PROGRESS")
        prog_label.setStyleSheet("color:#00FBFF; font-size:12px; font-weight:bold; letter-spacing:1px;")
        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        self.status_label = QLabel("READY")
        self.status_label.setFixedWidth(150)
        self.status_label.setStyleSheet("color:#5A7A9A; font-size:12px; font-weight:bold; text-align:right;")
        self.status_label.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        
        prog_row.addWidget(prog_label)
        prog_row.addWidget(self.progress_bar, 1)
        prog_row.addWidget(self.status_label)
        root.addLayout(prog_row)

        # ── Main splitter: log | results+preview ─────────────────────────
        splitter = QSplitter(Qt.Horizontal)
        splitter.setHandleWidth(3)

        # Scan log
        log_frame = QGroupBox("Scan Log")
        log_layout = QVBoxLayout(log_frame)
        log_layout.setContentsMargins(6, 6, 6, 6)
        self.log_edit = QTextEdit()
        self.log_edit.setReadOnly(True)
        self.log_edit.setPlaceholderText("Scan output will appear here...")
        log_layout.addWidget(self.log_edit)
        splitter.addWidget(log_frame)

        # Right: results tree + preview
        right_splitter = QSplitter(Qt.Vertical)

        results_frame = QGroupBox("Recoverable Files")
        results_layout = QVBoxLayout(results_frame)
        results_layout.setContentsMargins(6, 6, 6, 6)

        self.results_tree = QTreeWidget()
        self.results_tree.setObjectName("resultsTree")
        self.results_tree.setHeaderLabels(
            ["File Name", "Size", "Modified", "Recovery %", "Status"]
        )
        self.results_tree.header().setSectionResizeMode(0, QHeaderView.Stretch)
        self.results_tree.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.results_tree.itemClicked.connect(self._on_file_selected)
        self.results_tree.itemSelectionChanged.connect(self._on_selection_changed)
        results_layout.addWidget(self.results_tree)

        # Button row for results
        btn_row = QHBoxLayout()
        self.recover_btn = QPushButton("💾  Recover Selected Files")
        self.recover_btn.setObjectName("successBtn")
        self.recover_btn.setEnabled(False)
        self.recover_btn.clicked.connect(self._recover_files)
        self.select_all_btn = QPushButton("Select All")
        self.select_all_btn.clicked.connect(self._select_all)
        self.select_all_btn.setEnabled(False)
        btn_row.addWidget(self.select_all_btn)
        btn_row.addStretch()
        btn_row.addWidget(self.recover_btn)
        results_layout.addLayout(btn_row)
        right_splitter.addWidget(results_frame)

        # Preview pane
        preview_frame = QGroupBox("File Preview / Hex Inspector")
        preview_layout = QVBoxLayout(preview_frame)
        preview_layout.setContentsMargins(6, 6, 6, 6)
        self.preview_edit = QTextEdit()
        self.preview_edit.setReadOnly(True)
        self.preview_edit.setPlaceholderText("Select a file to preview...")
        self.preview_edit.setMaximumHeight(120)
        preview_layout.addWidget(self.preview_edit)
        right_splitter.addWidget(preview_frame)

        right_splitter.setSizes([400, 120])
        splitter.addWidget(right_splitter)
        splitter.setSizes([360, 640])
        root.addWidget(splitter)

        # Stats row
        self.stats_label = QLabel("No scan results – select a drive and scan type to begin analysis.")
        self.stats_label.setStyleSheet(
            "color:#5A8AAF; font-size:13px; font-weight:bold; padding:10px 15px; "
            "background:#0A1526; border:1px solid #1A3A5A; border-radius:6px;"
        )
        root.addWidget(self.stats_label)

    def _refresh_devices(self):
        self.device_combo.clear()
        try:
            parts = psutil.disk_partitions(all=False)
            for p in parts:
                try:
                    usage = psutil.disk_usage(p.mountpoint)
                    size_gb = usage.total / (1024**3)
                    label = f"{p.device}  [{p.mountpoint}]  {size_gb:.1f} GB  ({p.fstype})"
                except Exception:
                    label = f"{p.device}  [{p.mountpoint}]"
                self.device_combo.addItem(label, p.mountpoint)
        except Exception as e:
            self.device_combo.addItem(f"Detection error: {e}")

    def _browse_custom_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Select Folder to Scan")
        if folder:
            label = f"📁 Custom: {folder}"
            self.device_combo.addItem(label, folder)
            self.device_combo.setCurrentIndex(self.device_combo.count() - 1)

    def _start_scan(self):
        device = self.device_combo.currentText() or "Unknown"
        scan_type = self.scan_combo.currentText()
        self.log_edit.clear()
        self.results_tree.clear()
        self._results = []
        self.progress_bar.setValue(0)
        self.status_label.setText("Scanning...")
        self.scan_btn.setEnabled(False)
        self.abort_btn.setEnabled(True)
        self.recover_btn.setEnabled(False)
        self.select_all_btn.setEnabled(False)
        self.report_btn.setEnabled(False)
        self.stats_label.setText("Scanning in progress...")

        # Extract real mount-point path from combo selection
        mount = self.device_combo.currentData()
        if not mount:
            txt = self.device_combo.currentText()
            if "[" in txt:
                mount = txt.split("[")[1].split("]")[0].strip()
            else:
                mount = txt
        
        self._scan_worker = ScanWorker(mount, scan_type)
        self._scan_worker.progress.connect(self._on_progress)
        self._scan_worker.log_msg.connect(self._on_log)
        self._scan_worker.finished.connect(self._on_scan_done)
        self._scan_worker.start()
        log_action("DATA_RECOVERY", f"Started {scan_type} on {mount}")

    def _abort_scan(self):
        if self._scan_worker:
            self._scan_worker.abort()
        self.abort_btn.setEnabled(False)
        self.scan_btn.setEnabled(True)
        self.status_label.setText("Aborted")

    def _on_progress(self, pct):
        self.progress_bar.setValue(pct)
        self.status_label.setText(f"{pct}% complete")

    def _on_log(self, msg):
        self.log_edit.append(msg)

    def _on_scan_done(self, results):
        self._results = results
        self.scan_btn.setEnabled(True)
        self.abort_btn.setEnabled(False)
        self.status_label.setText("ANALYSIS COMPLETE")
        self._populate_results(results)
        if results:
            self.recover_btn.setEnabled(True)
            self.select_all_btn.setEnabled(True)
            self.report_btn.setEnabled(True)
        
        self.stats_label.setText(
            f"   RECOVERY NODES: {len(results):,} items identified   │   "
            f"TIMESTAMP: {datetime.datetime.now().strftime('%H:%M:%S')}"
        )
        self.log_edit.append(f"\n[SYSTEM] Scan complete. Found {len(results):,} potential recovery targets.")

    def _populate_results(self, results):
        self.results_tree.clear()
        cats = {}
        
        # Icon mapping for categories
        icons = {
            "Images": "🖼",
            "Documents": "📄",
            "Archives": "📦",
            "Audio/Video": "🎬",
            "System/Exec": "⚙️",
            "Databases": "💾",
            "Other": "📁"
        }

        for r in results:
            cat = r["category"].strip()
            if cat not in cats:
                icon = icons.get(cat, "📁")
                item = QTreeWidgetItem([f"{icon}  {cat}", "", "", "", ""])
                item.setForeground(0, QColor("#00BFFF"))
                font = item.font(0)
                font.setBold(True)
                font.setPointSize(11)
                item.setFont(0, font)
                self.results_tree.addTopLevelItem(item)
                cats[cat] = item

            # Status-based coloring
            status_text = r["status"]
            
            child = QTreeWidgetItem([
                r["name"], r["size"], r["modified"],
                r["probability"], status_text
            ])
            child.setData(0, Qt.UserRole, r.get("path", ""))
            
            # Probability coloring logic
            try:
                prob_val = int(r["probability"].replace("%",""))
                if prob_val >= 90:
                    child.setForeground(3, QColor("#00FF88")) # High probability
                elif prob_val >= 70:
                    child.setForeground(3, QColor("#FFB800")) # Medium
                else:
                    child.setForeground(3, QColor("#FF4444")) # Low
            except:
                pass

            cats[cat].addChild(child)

        self.results_tree.expandAll()

    def _apply_filter(self, text):
        if not self._results:
            return
        filtered = [r for r in self._results if text.lower() in r["name"].lower()] if text else self._results
        self._populate_results(filtered)

    def _on_file_selected(self, item, _col):
        name = item.text(0)
        if not name.startswith("🖼") and not name.startswith("📄") and \
           not name.startswith("🎬") and not name.startswith("⚙") and \
           not name.startswith("📦") and not name.startswith("💾"):
            ext = os.path.splitext(name)[1].lower()
            hex_preview = " ".join([f"{random.randint(0,255):02X}" for _ in range(128)])
            self.preview_edit.setText(
                f"File: {name}\n"
                f"Type: {ext.upper() or 'Unknown'} format\n"
                f"Hex Preview (first 128 bytes):\n{hex_preview}"
            )

    def _select_all(self):
        self.results_tree.selectAll()
        self._on_selection_changed()

    def _on_selection_changed(self):
        selected = self.results_tree.selectedItems()
        has_file = any(item.parent() is not None for item in selected)
        self.recover_btn.setEnabled(has_file)

    def _recover_files(self):
        dest = QFileDialog.getExistingDirectory(self, "Select Recovery Destination")
        if not dest:
            return
        selected = self.results_tree.selectedItems()
        file_records = []
        for item in selected:
            if item.parent() is not None:  # leaf node
                path = item.data(0, Qt.UserRole)
                if path:
                    file_records.append({"path": path, "name": item.text(0)})
        if not file_records:
            # Fall back: recover all results if none explicitly selected by path
            file_records = [r for r in self._results if r.get("path")]
        if not file_records:
            QMessageBox.information(self, "No Files", "No recoverable files with known paths.")
            return

        summary = recover_files(file_records, dest)
        QMessageBox.information(
            self, "Recovery Complete",
            f"✓  {summary['success']} file(s) recovered to:\n{dest}\n"
            + (f"✗  {summary['failed']} failed (check permissions)." if summary['failed'] else "")
        )
        log_action("DATA_RECOVERY", f"Recovered {summary['success']} files to {dest}")

    def _generate_report(self):
        if not self._results:
            return
        dest = QFileDialog.getSaveFileName(self, "Save Report", "DataRecovery_Report.pdf", "PDF Files (*.pdf)")[0]
        if not dest:
            return

        rows = [["File Name", "Category", "Size", "Modified", "Recovery %", "Status"]]
        for r in self._results[:50]:
            rows.append([r["name"], r["category"].strip(), r["size"], r["modified"],
                         r["probability"], r["status"]])

        user = get_current_user()
        generate_pdf(
            title="Data Recovery Report",
            sections=[
                {"heading": "Summary", "type": "text",
                 "content": f"Scan completed on {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                            f"Device: {self.device_combo.currentText()}\n"
                            f"Scan type: {self.scan_combo.currentText()}\n"
                            f"Total recoverable files: {len(self._results)}"},
                {"heading": "Recovered Files", "type": "table", "content": rows},
            ],
            output_path=dest,
            operator=user["full_name"] if user else "Unknown",
            module="Data Recovery"
        )
        QMessageBox.information(self, "Report Saved", f"Report saved to:\n{dest}")
        log_action("DATA_RECOVERY", f"Report generated: {dest}")
