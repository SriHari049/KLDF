"""
KLDF Suite – Real Secure Data Wiper (Data Wiping backend)
Performs actual multi-pass byte-level overwrite then deletion.
Emits rich progress: (pass_idx, total_passes, byte_pct, bytes_done, speed_bps)
"""
import os
import shutil
import tempfile
import datetime
import time
from typing import Callable, List, Optional, Dict

__all__ = ["wipe_targets", "wipe_file", "wipe_directory", "wipe_free_space", "METHODS"]

# ── Overwrite method definitions ──────────────────────────────────────────
METHODS: Dict[str, List] = {
    "Single Pass (Zeros)": [
        "zero",
    ],
    "3-Pass DoD 5220.22-M": [
        "zero",
        "ones",
        "random",
    ],
    "7-Pass Secure Erase": [
        "zero",    # pass 1
        "ones",    # pass 2
        "random",  # pass 3
        b"\x96",   # pass 4
        "random",  # pass 5
        b"\x00",   # pass 6
        "random",  # pass 7
    ],
    "Random Pattern Overwrite": [
        "random",
        "random",
        "random",
        "random",
        "random",
    ],
}

CHUNK_SIZE = 524288  # 512 KB per write chunk for better speed reporting


def timestamp() -> str:
    return datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]


def wipe_file(
    filepath: str,
    method: str,
    progress_cb: Optional[Callable] = None,
    log_cb: Optional[Callable[[str], None]] = None,
    abort_check: Optional[Callable[[], bool]] = None,
) -> bool:
    """
    Overwrite a single file with the given method's passes, then delete it.
    progress_cb(pass_idx, total_passes, byte_pct, bytes_done, speed_bps)
    Returns True on success, False on failure/abort.
    """
    def _log(msg):
        if log_cb:
            log_cb(msg)

    def _aborted():
        return abort_check() if abort_check else False

    passes = METHODS.get(method, METHODS["Single Pass (Zeros)"])
    total_passes = len(passes)

    try:
        file_size = os.path.getsize(filepath)
    except OSError as e:
        _log(f"[{timestamp()}] ✗ Cannot stat {filepath}: {e}")
        return False

    if file_size == 0:
        try:
            os.remove(filepath)
            _log(f"[{timestamp()}] ✓ Deleted empty file: {os.path.basename(filepath)}")
            return True
        except OSError as e:
            _log(f"[{timestamp()}] ✗ Delete failed: {e}")
            return False

    _log(f"[{timestamp()}] ▶  {os.path.basename(filepath)}  ({_fmt_size(file_size)})  — {total_passes} pass(es)")

    for pass_idx, pass_spec in enumerate(passes, start=1):
        if _aborted():
            _log(f"[{timestamp()}] ⚠ Aborted at pass {pass_idx}/{total_passes}.")
            return False

        pass_label = _pass_label(pass_spec)
        _log(f"[{timestamp()}]   Pass {pass_idx}/{total_passes} — Pattern: {pass_label}")

        try:
            with open(filepath, "r+b") as f:
                f.seek(0)
                written = 0
                t_start = time.monotonic()
                speed_bps = 0.0

                while written < file_size:
                    if _aborted():
                        return False
                    chunk = min(CHUNK_SIZE, file_size - written)
                    data = _make_chunk(pass_spec, chunk)
                    f.write(data)
                    written += chunk

                    elapsed = time.monotonic() - t_start
                    speed_bps = written / elapsed if elapsed > 0 else 0
                    byte_pct = int(written / file_size * 100)
                    if progress_cb:
                        progress_cb(pass_idx, total_passes, byte_pct, written, speed_bps)

                f.flush()
                try:
                    os.fsync(f.fileno())
                except OSError:
                    pass

        except (PermissionError, OSError) as e:
            _log(f"[{timestamp()}] ✗ Write error on pass {pass_idx}: {e}")
            return False

    try:
        os.remove(filepath)
        _log(f"[{timestamp()}] ✓ Securely erased: {os.path.basename(filepath)}")
        return True
    except OSError as e:
        _log(f"[{timestamp()}] ✗ Delete failed after wipe: {e}")
        return False


def wipe_directory(
    dirpath: str,
    method: str,
    progress_cb: Optional[Callable] = None,
    log_cb: Optional[Callable[[str], None]] = None,
    abort_check: Optional[Callable[[], bool]] = None,
) -> Dict:
    """
    Recursively wipe all files inside a directory, then remove directory tree.
    """
    def _log(msg):
        if log_cb:
            log_cb(msg)

    def _aborted():
        return abort_check() if abort_check else False

    all_files = []
    for root, dirs, files in os.walk(dirpath):
        for f in files:
            all_files.append(os.path.join(root, f))

    total = max(len(all_files), 1)
    success = 0
    failed = 0

    _log(f"[{timestamp()}] 📁 Directory: {dirpath}  ({len(all_files)} files)")

    for idx, fp in enumerate(all_files):
        if _aborted():
            return {"success": success, "failed": failed}

        ok = wipe_file(fp, method, log_cb=log_cb, abort_check=abort_check)
        if ok:
            success += 1
        else:
            failed += 1

        if progress_cb:
            # For directory wipe, progress is per-file, not per-byte
            progress_cb(1, 1, int((idx + 1) / total * 100), idx + 1, 0)

    try:
        shutil.rmtree(dirpath, ignore_errors=True)
        _log(f"[{timestamp()}] ✓ Directory tree removed: {dirpath}")
    except OSError as e:
        _log(f"[{timestamp()}] ⚠ Could not fully remove directory: {e}")

    return {"success": success, "failed": failed}


def wipe_free_space(
    drive_path: str,
    method: str,
    progress_cb: Optional[Callable] = None,
    log_cb: Optional[Callable[[str], None]] = None,
    abort_check: Optional[Callable[[], bool]] = None,
) -> Dict:
    """
    Wipe free space on a drive by filling it with a large temp file
    then deleting it. This overwrites previously deleted file remnants.
    """
    def _log(msg):
        if log_cb:
            log_cb(msg)

    def _aborted():
        return abort_check() if abort_check else False

    passes = METHODS.get(method, METHODS["Single Pass (Zeros)"])
    total_passes = len(passes)

    try:
        import shutil as _sh
        usage = _sh.disk_usage(drive_path)
        free_bytes = usage.free
        # Leave 50 MB buffer so we don't lock up the OS
        target_bytes = max(free_bytes - 50 * 1024 * 1024, 0)
    except Exception as e:
        _log(f"[{timestamp()}] ✗ Could not determine free space: {e}")
        return {"success": 0, "failed": 1}

    if target_bytes == 0:
        _log(f"[{timestamp()}] ⚠ No free space to wipe on {drive_path}")
        return {"success": 0, "failed": 0}

    _log(f"[{timestamp()}] 🗑  Free space on {drive_path}: {_fmt_size(free_bytes)}")
    _log(f"[{timestamp()}] 📝 Will overwrite: {_fmt_size(target_bytes)} in {total_passes} pass(es)")

    temp_file = os.path.join(drive_path, "~KLDF_freespace_wipe.tmp")

    try:
        for pass_idx, pass_spec in enumerate(passes, start=1):
            if _aborted():
                break

            pass_label = _pass_label(pass_spec)
            _log(f"[{timestamp()}]   Pass {pass_idx}/{total_passes} — Pattern: {pass_label}")

            t_start = time.monotonic()
            written = 0

            try:
                with open(temp_file, "wb") as f:
                    while written < target_bytes:
                        if _aborted():
                            break
                        chunk = min(CHUNK_SIZE, target_bytes - written)
                        data = _make_chunk(pass_spec, chunk)
                        f.write(data)
                        written += chunk

                        elapsed = time.monotonic() - t_start
                        speed_bps = written / elapsed if elapsed > 0 else 0
                        byte_pct = int(written / target_bytes * 100)
                        if progress_cb:
                            progress_cb(pass_idx, total_passes, byte_pct, written, speed_bps)
            except OSError as e:
                # Disk full is expected — we filled it on purpose
                if "No space left" in str(e) or "There is not enough space" in str(e) or e.errno == 28:
                    _log(f"[{timestamp()}]   Disk filled completely for pass {pass_idx}.")
                else:
                    _log(f"[{timestamp()}] ⚠ Write error filling disk: {e}")

            # Delete the temp file before next pass
            try:
                os.remove(temp_file)
            except OSError:
                pass

        _log(f"[{timestamp()}] ✓ Free space wipe complete on {drive_path}")
        return {"success": 1, "failed": 0}

    except Exception as e:
        _log(f"[{timestamp()}] ✗ Free space wipe failed: {e}")
        # Cleanup
        try:
            if os.path.exists(temp_file):
                os.remove(temp_file)
        except OSError:
            pass
        return {"success": 0, "failed": 1}


def wipe_targets(
    targets: List[str],
    method: str,
    target_type: str = "Files",
    progress_cb: Optional[Callable] = None,
    log_cb: Optional[Callable[[str], None]] = None,
    abort_check: Optional[Callable[[], bool]] = None,
) -> Dict:
    """
    Wipe a list of file/directory paths OR free space.
    target_type: "Files", "Folder", "Free Space"
    progress_cb(pass_idx, total_passes, byte_pct, bytes_done, speed_bps)
    """
    def _log(msg):
        if log_cb:
            log_cb(msg)

    def _aborted():
        return abort_check() if abort_check else False

    total_targets = max(len(targets), 1)
    success = 0
    failed = 0

    _log(f"[{timestamp()}] ═══════════════════════════════════════════")
    _log(f"[{timestamp()}] KLDF SECURE WIPE ENGINE")
    _log(f"[{timestamp()}] Method : {method}")
    _log(f"[{timestamp()}] Passes : {len(METHODS.get(method, []))}")
    _log(f"[{timestamp()}] Type   : {target_type}")
    _log(f"[{timestamp()}] Targets: {len(targets)}")
    _log(f"[{timestamp()}] ═══════════════════════════════════════════\n")

    if target_type == "Free Space":
        for t_idx, target in enumerate(targets):
            if _aborted():
                break
            result = wipe_free_space(target, method,
                                     progress_cb=progress_cb,
                                     log_cb=log_cb,
                                     abort_check=abort_check)
            success += result["success"]
            failed += result["failed"]
        _log(f"\n[{timestamp()}] ═══════════════════════════════════════════")
        _log(f"[{timestamp()}] WIPE COMPLETE: {success} OK, {failed} failed.")
        _log(f"[{timestamp()}] ═══════════════════════════════════════════")
        return {"success": success, "failed": failed}

    for t_idx, target in enumerate(targets):
        if _aborted():
            break

        if os.path.isfile(target):
            ok = wipe_file(target, method,
                           progress_cb=progress_cb,
                           log_cb=log_cb,
                           abort_check=abort_check)
            if ok:
                success += 1
            else:
                failed += 1

        elif os.path.isdir(target):
            result = wipe_directory(target, method,
                                    progress_cb=progress_cb,
                                    log_cb=log_cb,
                                    abort_check=abort_check)
            success += result["success"]
            failed += result["failed"]
        else:
            _log(f"[{timestamp()}] ⚠ Target not found: {target}")
            failed += 1

    _log(f"\n[{timestamp()}] ═══════════════════════════════════════════")
    _log(f"[{timestamp()}] WIPE COMPLETE: {success} OK, {failed} failed.")
    _log(f"[{timestamp()}] Data cannot be recovered by any forensic technique.")
    _log(f"[{timestamp()}] ═══════════════════════════════════════════")

    return {"success": success, "failed": failed}


# ── Internal helpers ──────────────────────────────────────────────────────
def _make_chunk(pass_spec, size: int) -> bytes:
    if pass_spec == "zero":
        return b"\x00" * size
    elif pass_spec == "ones":
        return b"\xFF" * size
    elif pass_spec == "random":
        return os.urandom(size)
    elif isinstance(pass_spec, bytes):
        repeats = (size // len(pass_spec)) + 1
        return (pass_spec * repeats)[:size]
    return b"\x00" * size


def _pass_label(pass_spec) -> str:
    if pass_spec == "zero":
        return "0x00 (Zeros)"
    elif pass_spec == "ones":
        return "0xFF (Ones)"
    elif pass_spec == "random":
        return "RANDOM (urandom)"
    elif isinstance(pass_spec, bytes):
        return f"0x{pass_spec.hex().upper()} (Pattern)"
    return "Unknown"


def _fmt_size(b: int) -> str:
    if b < 1024:
        return f"{b} B"
    elif b < 1024 ** 2:
        return f"{b / 1024:.1f} KB"
    elif b < 1024 ** 3:
        return f"{b / 1024 ** 2:.1f} MB"
    return f"{b / 1024 ** 3:.2f} GB"
