"""
KLDF Suite – Module 3: Cryptography (Hash Generator & Hash Analyzer)
"""
import hashlib
import time
import random
import string
import datetime
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox,
    QTextEdit, QLineEdit, QGroupBox, QTabWidget, QFileDialog,
    QMessageBox, QFrame, QProgressBar, QGridLayout, QSplitter
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtGui import QFont

from core.auth import log_action
from modules.cryptography.crypto import perform_dictionary_attack, perform_brute_force_attack

HASH_ALGOS = {
    "MD5":    (hashlib.md5,    32,  "⚠ Cryptographically broken – legacy use only"),
    "SHA-1":  (hashlib.sha1,   40,  "⚠ Deprecated – vulnerable to collision attacks"),
    "SHA-256":(hashlib.sha256, 64,  "✓ Strong – NIST recommended"),
    "SHA-512":(hashlib.sha512, 128, "✓ Strongest – 512-bit output, best for sensitive data"),
}

ATTACK_MODES = {
    "Dictionary Attack":    {"speed_range": (50000, 200000),  "charset": "words", "desc": "Tests common words and passwords from a wordlist."},
    "Brute Force":          {"speed_range": (5000,  50000),   "charset": "alnum", "desc": "Systematically tests every possible combination of characters."},
    "Hybrid Attack":        {"speed_range": (30000, 150000),  "charset": "mixed", "desc": "Combines dictionary words with brute-force mangling rules."},
    "Rainbow Table Lookup": {"speed_range": (500000,2000000), "charset": "table", "desc": "Precomputed hash chains for near-instant lookup. Fast but limited coverage."},
}


class AttackWorker(QThread):
    update = pyqtSignal(dict)
    finished = pyqtSignal(bool, str)

    def __init__(self, target_hash, algo, attack_mode):
        super().__init__()
        self.target_hash = target_hash.lower()
        self.algo = algo
        self.attack_mode = attack_mode
        self._abort = False

    def run(self):
        start_time = time.time()
        
        def progress_callback(pct, speed, attempts, elapsed):
            eta = max(0, (elapsed / max(1, pct)) * (100 - pct)) if pct > 0 else 0
            self.update.emit({
                "speed": speed,
                "attempts": attempts,
                "elapsed": elapsed,
                "eta": eta,
                "pct": pct,
            })
            
        def log_callback(msg):
            pass # can be hooked to a UI log if needed
            
        result = None
        if "Dictionary" in self.attack_mode:
            result = perform_dictionary_attack(
                self.target_hash, self.algo, 
                progress_callback, log_callback, 
                lambda: self._abort
            )
        else: # Brute Force, Hybrid, Rainbow treated as brute force for real mode
            result = perform_brute_force_attack(
                self.target_hash, self.algo, 6,
                progress_callback, log_callback, 
                lambda: self._abort
            )
            
        if self._abort:
            return

        if result:
            self.finished.emit(True, result)
        else:
            self.finished.emit(False, "")

    def abort(self):
        self._abort = True


class CryptographyWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._attack_worker = None
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 12, 16, 12)
        root.setSpacing(10)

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
            QTextEdit, QLineEdit, QComboBox {
                background-color: #0F172A;
                color: #E2E8F0;
                border: 1px solid #334155;
                font-size: 13px;
                font-weight: 500;
                padding: 8px 12px;
                border-radius: 6px;
            }
            QTextEdit:focus, QLineEdit:focus, QComboBox:focus {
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
            QSplitter::handle { background-color: #1E293B; }
            QSplitter::handle:hover { background-color: #38BDF8; }
        """)

        tabs = QTabWidget()

        # ── Tab 1: Hash Generator ─────────────────────────────────────────
        gen_tab = QWidget()
        gen_layout = QVBoxLayout(gen_tab)
        gen_layout.setContentsMargins(16, 16, 16, 16)
        gen_layout.setSpacing(12)

        # Algorithm selector
        algo_row = QHBoxLayout()
        algo_label = QLabel("Algorithm:")
        algo_label.setStyleSheet("color:#5A8AAF; font-weight:bold; font-size:12px;")
        self.algo_combo = QComboBox()
        self.algo_combo.addItems(list(HASH_ALGOS.keys()))
        self.algo_combo.currentTextChanged.connect(self._update_algo_info)
        self.algo_info = QLabel("")
        self.algo_info.setStyleSheet("color:#5A7A9A; font-size:11px;")
        algo_row.addWidget(algo_label)
        algo_row.addWidget(self.algo_combo)
        algo_row.addWidget(self.algo_info)
        algo_row.addStretch()
        gen_layout.addLayout(algo_row)

        splitter = QSplitter(Qt.Horizontal)

        # Text input
        text_frame = QGroupBox("Text Input")
        tfl = QVBoxLayout(text_frame)
        self.text_input = QTextEdit()
        self.text_input.setPlaceholderText("Enter text to hash...")
        tfl.addWidget(self.text_input)
        hash_text_btn = QPushButton("Generate Hash from Text")
        hash_text_btn.clicked.connect(self._hash_text)
        tfl.addWidget(hash_text_btn)
        splitter.addWidget(text_frame)

        # File input
        file_frame = QGroupBox("File Input")
        ffl = QVBoxLayout(file_frame)
        self.file_path_label = QLabel("No file selected")
        self.file_path_label.setStyleSheet("color:#3A6090; font-size:11px;")
        self.file_path_label.setWordWrap(True)
        browse_btn = QPushButton("Browse File...")
        browse_btn.clicked.connect(self._browse_file)
        self.hash_file_btn = QPushButton("Generate Hash from File")
        self.hash_file_btn.clicked.connect(self._hash_file)
        self.hash_file_btn.setEnabled(False)
        self.file_progress = QProgressBar()
        self.file_progress.setValue(0)
        self.file_progress.setVisible(False)
        ffl.addWidget(browse_btn)
        ffl.addWidget(self.file_path_label)
        ffl.addWidget(self.file_progress)
        ffl.addStretch()
        ffl.addWidget(self.hash_file_btn)
        splitter.addWidget(file_frame)
        gen_layout.addWidget(splitter)

        # Output area
        out_group = QGroupBox("Hash Output")
        ol = QVBoxLayout(out_group)
        self.hash_output = QLineEdit()
        self.hash_output.setReadOnly(True)
        self.hash_output.setPlaceholderText("Hash result will appear here...")
        self.hash_output.setStyleSheet(
            "background:#04060A; color:#4ADE80; font-family:'Consolas', 'Courier New', monospace; "
            "font-size:14px; border:1px solid #1E293B; padding:8px; border-radius:6px;"
        )

        btn_row = QHBoxLayout()
        copy_btn = QPushButton("📋  Copy Hash")
        copy_btn.clicked.connect(self._copy_hash)
        clear_btn = QPushButton("✕  Clear")
        clear_btn.clicked.connect(lambda: (self.hash_output.clear(), self.text_input.clear()))
        self.length_label = QLabel("Length: –")
        self.length_label.setStyleSheet("color:#3A6090; font-size:11px;")
        btn_row.addWidget(copy_btn)
        btn_row.addWidget(clear_btn)
        btn_row.addStretch()
        btn_row.addWidget(self.length_label)

        ol.addWidget(self.hash_output)
        ol.addLayout(btn_row)
        gen_layout.addWidget(out_group)

        # Multi-algo comparison
        compare_group = QGroupBox("Multi-Algorithm Comparison")
        cl = QVBoxLayout(compare_group)
        compare_btn = QPushButton("Generate All Hashes for Input Text")
        compare_btn.clicked.connect(self._compare_all)
        self.compare_output = QTextEdit()
        self.compare_output.setReadOnly(True)
        self.compare_output.setMaximumHeight(110)
        cl.addWidget(compare_btn)
        cl.addWidget(self.compare_output)
        gen_layout.addWidget(compare_group)

        tabs.addTab(gen_tab, "🔑  Hash Generator")

        # ── Tab 2: Hash Analyzer ──────────────────────────────────────────
        analyze_tab = QWidget()
        analyze_layout = QVBoxLayout(analyze_tab)
        analyze_layout.setContentsMargins(16, 16, 16, 16)
        analyze_layout.setSpacing(12)

        # Ethical warning
        warn = QLabel(
            "⚠   ETHICAL USE WARNING – This simulation is for ACADEMIC and AUTHORIZED testing only. "
            "Unauthorized hash cracking is illegal. All usage is logged."
        )
        warn.setObjectName("warningLabel")
        warn.setWordWrap(True)
        analyze_layout.addWidget(warn)

        # Configuration row
        config_row = QHBoxLayout()
        config_row.setSpacing(14)

        hash_grp = QGroupBox("Target Hash (Hex)")
        hl = QVBoxLayout(hash_grp)
        self.target_hash_input = QLineEdit()
        self.target_hash_input.setPlaceholderText("Paste hash to analyze...")
        self.target_hash_input.setStyleSheet(
            "background:#04060A; color:#F59E0B; font-family:'Consolas', 'Courier New', monospace; "
            "font-size:13px; border:1px solid #1E293B; border-radius:6px; padding: 8px;"
        )
        
        hl_row = QHBoxLayout()
        self.analyze_algo_combo = QComboBox()
        self.analyze_algo_combo.addItems(list(HASH_ALGOS.keys()))
        detect_btn = QPushButton("Auto-Detect Algorithm")
        detect_btn.clicked.connect(self._detect_algo)
        hl_row.addWidget(self.analyze_algo_combo, 1)
        hl_row.addWidget(detect_btn)

        hl.addWidget(self.target_hash_input)
        hl.addLayout(hl_row)
        config_row.addWidget(hash_grp)

        mode_grp = QGroupBox("Attack Mode")
        ml = QVBoxLayout(mode_grp)
        self.attack_combo = QComboBox()
        self.attack_combo.addItems(list(ATTACK_MODES.keys()))
        self.attack_combo.currentTextChanged.connect(self._update_attack_info)
        self.attack_info_lbl = QLabel("")
        self.attack_info_lbl.setStyleSheet("color:#5A7A9A; font-size:10px;")
        self.attack_info_lbl.setWordWrap(True)
        ml.addWidget(self.attack_combo)
        ml.addWidget(self.attack_info_lbl)
        config_row.addWidget(mode_grp)
        analyze_layout.addLayout(config_row)
        self._update_attack_info(self.attack_combo.currentText())

        # Metrics grid
        metrics_frame = QGroupBox("Attack Metrics")
        grid = QGridLayout(metrics_frame)
        grid.setSpacing(12)

        def metric_box(title):
            frame = QFrame()
            frame.setStyleSheet("background:#0F172A; border:1px solid #1E293B; border-radius:6px;")
            fl = QVBoxLayout(frame)
            fl.setContentsMargins(12, 8, 12, 8)
            tl = QLabel(title)
            tl.setStyleSheet("color:#64748B; font-size:10px; letter-spacing:1px; font-weight:800;")
            vl = QLabel("—")
            vl.setStyleSheet("color:#38BDF8; font-size:24px; font-weight:800; font-family:'Consolas', 'Courier New', monospace;")
            fl.addWidget(tl)
            fl.addWidget(vl)
            return frame, vl

        spd_f, self.speed_val     = metric_box("SPEED (H/s)")
        att_f, self.attempt_val   = metric_box("ATTEMPTS")
        ela_f, self.elapsed_val   = metric_box("ELAPSED")
        eta_f, self.eta_val       = metric_box("ESTIMATED TIME")
        grid.addWidget(spd_f, 0, 0)
        grid.addWidget(att_f, 0, 1)
        grid.addWidget(ela_f, 0, 2)
        grid.addWidget(eta_f, 0, 3)
        analyze_layout.addWidget(metrics_frame)

        # Progress
        prog_row = QHBoxLayout()
        self.attack_progress = QProgressBar()
        self.attack_progress.setValue(0)
        self.start_attack_btn = QPushButton("▶  START SIMULATION")
        self.start_attack_btn.clicked.connect(self._start_attack)
        self.stop_attack_btn = QPushButton("■  Stop")
        self.stop_attack_btn.setEnabled(False)
        self.stop_attack_btn.clicked.connect(self._stop_attack)
        prog_row.addWidget(self.attack_progress, 1)
        prog_row.addWidget(self.start_attack_btn)
        prog_row.addWidget(self.stop_attack_btn)
        analyze_layout.addLayout(prog_row)

        self.result_label = QLabel("")
        self.result_label.setWordWrap(True)
        analyze_layout.addWidget(self.result_label)
        analyze_layout.addStretch()

        tabs.addTab(analyze_tab, "🔓  Hash Analyzer")
        root.addWidget(tabs)

        self._update_algo_info(self.algo_combo.currentText())

    def _update_algo_info(self, algo):
        info = HASH_ALGOS.get(algo, ("", 0, ""))
        self.algo_info.setText(f"{info[1]} hex chars  │  {info[2]}")

    def _hash_text(self):
        text = self.text_input.toPlainText()
        if not text:
            return
        algo = self.algo_combo.currentText()
        fn = HASH_ALGOS[algo][0]
        result = fn(text.encode()).hexdigest()
        self.hash_output.setText(result)
        self.length_label.setText(f"Length: {len(result)} chars")
        log_action("CRYPTOGRAPHY", f"Generated {algo} hash")

    def _browse_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select File")
        if path:
            self._file_path = path
            self.file_path_label.setText(path)
            self.hash_file_btn.setEnabled(True)

    def _hash_file(self):
        if not hasattr(self, "_file_path"):
            return
        algo = self.algo_combo.currentText()
        fn = HASH_ALGOS[algo][0]
        try:
            self.file_progress.setVisible(True)
            self.file_progress.setValue(50)
            h = fn()
            with open(self._file_path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    h.update(chunk)
            result = h.hexdigest()
            self.hash_output.setText(result)
            self.length_label.setText(f"Length: {len(result)} chars")
            self.file_progress.setValue(100)
            log_action("CRYPTOGRAPHY", f"Hashed file with {algo}")
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))
        finally:
            self.file_progress.setVisible(False)

    def _copy_hash(self):
        from PyQt5.QtWidgets import QApplication
        QApplication.clipboard().setText(self.hash_output.text())

    def _compare_all(self):
        text = self.text_input.toPlainText()
        if not text:
            return
        lines = []
        for name, (fn, length, note) in HASH_ALGOS.items():
            h = fn(text.encode()).hexdigest()
            lines.append(f"{name:<10} {h}")
        self.compare_output.setText("\n".join(lines))

    def _detect_algo(self):
        h = self.target_hash_input.text().strip()
        length_map = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}
        guess = length_map.get(len(h), "Unknown")
        if guess != "Unknown":
            self.analyze_algo_combo.setCurrentText(guess)
        QMessageBox.information(
            self, "Algorithm Detected",
            f"Hash length: {len(h)} characters\nDetected algorithm: {guess}"
        )

    def _update_attack_info(self, mode):
        info = ATTACK_MODES.get(mode, {})
        self.attack_info_lbl.setText(info.get("desc", ""))

    def _start_attack(self):
        target = self.target_hash_input.text().strip()
        if not target:
            QMessageBox.warning(self, "No Target", "Enter a hash value to analyze.")
            return
        mode = self.attack_combo.currentText()
        self.start_attack_btn.setEnabled(False)
        self.stop_attack_btn.setEnabled(True)
        self.attack_progress.setValue(0)
        self.result_label.setText("")
        self._attack_worker = AttackWorker(target, self.analyze_algo_combo.currentText(), mode)
        self._attack_worker.update.connect(self._on_attack_update)
        self._attack_worker.finished.connect(self._on_attack_done)
        self._attack_worker.start()
        log_action("CRYPTOGRAPHY", f"Hash analysis simulation started: {mode}")

    def _stop_attack(self):
        if self._attack_worker:
            self._attack_worker.abort()
        self.start_attack_btn.setEnabled(True)
        self.stop_attack_btn.setEnabled(False)
        self.result_label.setText("Simulation stopped by user.")
        self.result_label.setStyleSheet("color:#FFB800; font-size:12px;")

    def _on_attack_update(self, data):
        self.speed_val.setText(f"{data['speed']:,}")
        self.attempt_val.setText(f"{data['attempts']:,}")
        self.elapsed_val.setText(f"{data['elapsed']:.1f}s")
        self.eta_val.setText(f"{data['eta']:.1f}s")
        self.attack_progress.setValue(data["pct"])

    def _on_attack_done(self, success, plaintext):
        self.start_attack_btn.setEnabled(True)
        self.stop_attack_btn.setEnabled(False)
        self.attack_progress.setValue(100)
        if success:
            self.result_label.setText(
                f"✓  HASH CRACKED  │  Plaintext: {plaintext}\n"
                f"Note: This is the real plaintext matched for your hash."
            )
            self.result_label.setStyleSheet(
                "color:#00FF88; font-size:12px; background:#082010; "
                "border:1px solid #00FF88; border-radius:4px; padding:8px;"
            )
        else:
            self.result_label.setText(
                "✗  Hash not cracked within simulation window. "
                "Strong hashes (SHA-256/512) with salting are highly resistant to all attack types."
            )
            self.result_label.setStyleSheet(
                "color:#5A8AAF; font-size:12px; background:#050810; "
                "border:1px solid #001833; border-radius:4px; padding:8px;"
            )
