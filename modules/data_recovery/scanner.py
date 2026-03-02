"""
KLDF Suite – Real Filesystem Scanner (Data Recovery backend)
Performs actual OS walk to find and catalogue files on a drive.
Includes Real File Carving and Recycle Bin parsing for deleted files.
"""
import os
import datetime
import shutil
import tempfile
import struct
from typing import Callable, List, Dict, Optional

from core.utils import (
    get_file_category, detect_magic_type, format_size, timestamp
)

# Port scan is not used here, kept for consistency
__all__ = ["scan_filesystem", "recover_files"]


def scan_filesystem(
    root_path: str,
    scan_type: str,
    progress_cb: Optional[Callable[[int], None]] = None,
    log_cb: Optional[Callable[[str], None]] = None,
    abort_check: Optional[Callable[[], bool]] = None,
) -> List[Dict]:
    """
    Walk the real filesystem from root_path and return a list of file records.

    Scan types:
    - Quick Scan : top 3 directory levels, no hidden files, no magic detection
    - Deep Scan  : unlimited depth, includes hidden files, magic-byte type detection
    - Raw Sector Scan : same as Deep + reports extension/type mismatches
    """
    results: List[Dict] = []

    max_depth    = 3 if scan_type == "Quick Scan" else None
    check_magic  = scan_type != "Quick Scan"
    incl_hidden  = scan_type != "Quick Scan"

    def _log(msg):
        if log_cb:
            log_cb(msg)

    def _aborted():
        return abort_check() if abort_check else False

    _log(f"[{timestamp()}] ══════════════════════════════════════")
    _log(f"[{timestamp()}] KLDF Scanner – {scan_type}")
    _log(f"[{timestamp()}] Root: {root_path}")
    _log(f"[{timestamp()}] Magic detection: {'ON' if check_magic else 'OFF'}")
    _log(f"[{timestamp()}] Hidden files: {'YES' if incl_hidden else 'NO'}")
    _log(f"[{timestamp()}] ══════════════════════════════════════\n")

    if scan_type == "Recycle Bin Analysis":
        results = _parse_recycle_bin(root_path, log_cb, abort_check, progress_cb)
        _log(f"[{timestamp()}] Recycle Bin scan complete. Found {len(results)} deleted files.")
        if progress_cb: progress_cb(100)
        return results

    if scan_type == "Raw Sector Scan":
        results = _carve_raw_drive(root_path, log_cb, abort_check, progress_cb)
        _log(f"[{timestamp()}] Raw Sector Carving complete. Recovered {len(results)} fragmented files.")
        if progress_cb: progress_cb(100)
        return results

    # ── Phase 1: collect all file paths ──────────────────────────────────
    all_files: List[str] = []
    _log(f"[{timestamp()}] Phase 1: Indexing directory structure...")

    try:
        for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
            if _aborted():
                _log(f"[{timestamp()}] ⚠ Scan aborted during index phase.")
                return results

            # Depth limit
            if max_depth is not None:
                rel = os.path.relpath(dirpath, root_path)
                depth = 0 if rel == "." else rel.count(os.sep) + 1
                if depth >= max_depth:
                    dirnames.clear()
                    continue

            # Hidden directory filter
            if not incl_hidden:
                dirnames[:] = [
                    d for d in dirnames
                    if not d.startswith(".") and not _is_system_dir(d)
                ]

            for fname in filenames:
                if not incl_hidden and (fname.startswith(".") or _is_system_file(fname)):
                    continue
                all_files.append(os.path.join(dirpath, fname))

    except (PermissionError, OSError) as e:
        _log(f"[{timestamp()}] ⚠ Access error walking root: {e}")

    total = max(len(all_files), 1)
    _log(f"[{timestamp()}] Phase 1 complete – {len(all_files):,} files found.\n")
    _log(f"[{timestamp()}] Phase 2: Analysing files...")

    # ── Phase 2: analyse each file ────────────────────────────────────────
    for idx, filepath in enumerate(all_files):
        if _aborted():
            _log(f"[{timestamp()}] ⚠ Scan aborted by user.")
            return results

        pct = int((idx + 1) / total * 100)
        if progress_cb:
            progress_cb(pct)

        try:
            st = os.stat(filepath)
            size_bytes = st.st_size
            modified   = datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d")
            fname      = os.path.basename(filepath)
            ext        = os.path.splitext(fname)[1].lower()
            category   = get_file_category(ext)

            magic_type    = ""
            magic_mismatch = False
            status        = "Intact"

            if check_magic and size_bytes > 0:
                magic_type = detect_magic_type(filepath)
                if magic_type and ext:
                    magic_mismatch = _check_extension_mismatch(ext, magic_type)
                    if magic_mismatch:
                        status = "⚠ Type Mismatch"
                        _log(
                            f"[{timestamp()}] ⚠ MISMATCH: {fname}  "
                            f"ext={ext}  magic={magic_type}"
                        )

            record = {
                "category":    category,
                "name":        fname,
                "path":        filepath,
                "size":        format_size(size_bytes),
                "size_bytes":  size_bytes,
                "modified":    modified,
                "probability": "100%",
                "status":      status,
                "magic_type":  magic_type,
                "extension":   ext,
            }
            results.append(record)

            if idx % 100 == 0 and idx > 0:
                _log(
                    f"[{timestamp()}] Analysed {idx:,}/{len(all_files):,} – "
                    f"{idx*100//len(all_files)}% – {category.strip()}: {fname[:40]}"
                )

        except (PermissionError, OSError) as e:
            _log(f"[{timestamp()}] ⚠ Skipped (no access): {filepath}")

    if scan_type == "Deep Scan":
        _log(f"\n[{timestamp()}] Phase 3: Checking Recycle Bin for deleted items from this path...")
        try:
            rb_results = _parse_recycle_bin(root_path, None, abort_check, None)
            target_path_abs = os.path.abspath(root_path).lower().rstrip(os.sep)
            added = 0
            for r in rb_results:
                if _aborted(): return results
                
                orig = r.get("orig_path", "").lower()
                # Normalize paths for absolute matching
                try:
                    orig_abs = os.path.abspath(orig).lower().rstrip(os.sep)
                except:
                    orig_abs = orig

                if orig_abs.startswith(target_path_abs):
                    results.append(r)
                    added += 1
                    
            if added > 0:
                _log(f"[{timestamp()}] ✓ Found {added} deleted file(s) from this folder in the Recycle Bin.")
            else:
                _log(f"[{timestamp()}] No deleted files found in Recycle Bin for this specific folder.")
        except Exception as e:
            _log(f"[{timestamp()}] ⚠ Recycle Bin check failed: {e}")


    _log(f"\n[{timestamp()}] ══════════════════════════════════════")
    _log(f"[{timestamp()}] Scan complete – {len(results):,} files catalogued.")
    _log(f"[{timestamp()}] ══════════════════════════════════════")

    if progress_cb:
        progress_cb(100)

    return results


def recover_files(
    records: List[Dict],
    destination: str,
    progress_cb: Optional[Callable[[int], None]] = None,
    log_cb: Optional[Callable[[str], None]] = None,
) -> Dict:
    """
    Copy the selected file records to the destination directory.
    Returns a summary dict with counts of success/fail.
    """
    os.makedirs(destination, exist_ok=True)

    total   = max(len(records), 1)
    success = 0
    failed  = 0

    def _log(msg):
        if log_cb:
            log_cb(msg)

    _log(f"[{timestamp()}] Recovery started – {len(records)} files → {destination}")

    for idx, rec in enumerate(records):
        pct = int((idx + 1) / total * 100)
        if progress_cb:
            progress_cb(pct)

        src  = rec.get("path", "")
        name = rec.get("name", "unknown")
        dst  = os.path.join(destination, name)

        # Avoid overwrite – append numeric suffix if file exists
        if os.path.exists(dst):
            base, ext = os.path.splitext(name)
            dst = os.path.join(destination, f"{base}_{idx}{ext}")

        try:
            try:
                shutil.copy2(src, dst)
            except OSError:
                shutil.copy(src, dst)
            success += 1
            _log(f"[{timestamp()}] ✓ Recovered: {name}")
        except Exception as e:
            failed += 1
            _log(f"[{timestamp()}] ✗ Failed: {name} – {e}")

    _log(f"[{timestamp()}] Recovery complete – {success} OK, {failed} failed.")
    return {"success": success, "failed": failed, "destination": destination}


# ── Helpers ───────────────────────────────────────────────────────────────
_SYSTEM_DIRS = {
    "$recycle.bin", "system volume information", "windows", "program files",
    "program files (x86)", "programdata", "recovery", "boot",
    ".git", "__pycache__", "node_modules", ".svn",
}

_SYSTEM_FILES = {
    "desktop.ini", "thumbs.db", "ntldr", "bootmgr", "pagefile.sys",
    "hiberfil.sys", "swapfile.sys",
}


def _is_system_dir(name: str) -> bool:
    return name.lower() in _SYSTEM_DIRS


def _is_system_file(name: str) -> bool:
    return name.lower() in _SYSTEM_FILES


_MAGIC_EXT_MAP = {
    "JPEG Image":             {".jpg", ".jpeg"},
    "PNG Image":              {".png"},
    "GIF Image":              {".gif"},
    "BMP Image":              {".bmp"},
    "TIFF Image":             {".tif", ".tiff"},
    "PDF Document":           {".pdf"},
    "ZIP/Office Archive":     {".zip", ".docx", ".xlsx", ".pptx", ".odt", ".jar"},
    "Legacy Office Document": {".doc", ".xls", ".ppt"},
    "Windows Executable (PE)":  {".exe", ".dll", ".sys", ".scr"},
    "Linux ELF Executable":   {".elf", ".so", ".bin"},
    "RAR Archive":            {".rar"},
    "RAR5 Archive":           {".rar"},
    "7-Zip Archive":          {".7z"},
    "GZIP Stream":            {".gz", ".tgz"},
    "BZIP2 Archive":          {".bz2"},
    "SQLite Database":        {".db", ".sqlite", ".sqlite3"},
    "MP3 Audio":              {".mp3"},
    "FLAC Audio":             {".flac"},
    "OGG Audio/Video":        {".ogg", ".ogv"},
    "MP4 Video":              {".mp4", ".m4v"},
    "RIFF Media (AVI/WAV)":   {".avi", ".wav"},
}


def _check_extension_mismatch(ext: str, magic_label: str) -> bool:
    """Return True if the extension doesn't match the magic-detected type."""
    expected_exts = _MAGIC_EXT_MAP.get(magic_label)
    if expected_exts is None:
        return False
    return ext not in expected_exts


def _parse_recycle_bin(drive_path: str, log_cb, abort_check, progress_cb) -> List[Dict]:
    """Parse Windows $Recycle.Bin to recover deleted files and their original names."""
    # Ensure we get the drive root correctly (e.g. C:\)
    drive_part = os.path.splitdrive(os.path.abspath(drive_path))[0]
    if not drive_part:
        drive_part = "C:"
    
    # Ensure drive has a trailing backslash for path join to correctly reference root
    drive_root = drive_part + os.sep
    recycle_dir = os.path.join(drive_root, "$Recycle.Bin")
    results = []
    
    if not os.path.exists(recycle_dir):
        if log_cb: log_cb(f"⚠ $Recycle.Bin not found on {drive_part}")
        return results

    try:
        user_dirs = os.listdir(recycle_dir)
        total = max(len(user_dirs), 1)
        for idx, sid in enumerate(user_dirs):
            sid_path = os.path.join(recycle_dir, sid)
            if not os.path.isdir(sid_path): continue
            
            if log_cb: log_cb(f"[{timestamp()}] Scanning SID: {sid}")
            try:
                files = os.listdir(sid_path)
                i_files = [f for f in files if f.startswith("$I")]
                for i_name in i_files:
                    if abort_check and abort_check(): return results
                    
                    i_path = os.path.join(sid_path, i_name)
                    r_name = "$R" + i_name[2:]
                    r_path = os.path.join(sid_path, r_name)
                    
                    if not os.path.exists(r_path):
                        continue # Recoverable data is missing
                        
                    with open(i_path, "rb") as f:
                        header = f.read(28)
                        if len(header) < 28: continue
                        
                        version = struct.unpack_from("<Q", header, 0)[0]
                        orig_size = struct.unpack_from("<Q", header, 8)[0]
                        del_time_ft = struct.unpack_from("<Q", header, 16)[0]
                        
                        unix_time = (del_time_ft - 116444736000000000) / 10000000
                        if unix_time < 0: unix_time = 0
                        try:
                            del_time_str = datetime.datetime.fromtimestamp(unix_time).strftime("%Y-%m-%d %H:%M:%S")
                        except Exception:
                            del_time_str = "Unknown"
                            
                        if version == 1:
                            f.seek(24)
                            orig_path = f.read(520).decode('utf-16le', errors='ignore').rstrip('\x00')
                        elif version == 2:
                            path_len = struct.unpack_from("<I", header, 24)[0]
                            f.seek(28)
                            orig_path = f.read(path_len * 2).decode('utf-16le', errors='ignore').rstrip('\x00')
                        else:
                            orig_path = f"Unknown_Original_Name_{r_name}.bin"

                        fname = os.path.basename(orig_path)
                        ext = os.path.splitext(fname)[1].lower()
                        cat = get_file_category(ext)
                        
                        results.append({
                            "category": cat,
                            "name": fname,
                            "path": r_path,
                            "orig_path": orig_path,
                            "size": format_size(orig_size),
                            "size_bytes": orig_size,
                            "modified": del_time_str,
                            "probability": "100%",
                            "status": "Deleted (Recycle Bin)",
                            "magic_type": "",
                            "extension": ext
                        })
            except Exception as e:
                if log_cb: log_cb(f"⚠ Error reading SID {sid}: {e}")
                
            if progress_cb: progress_cb(int((idx+1)/total * 100))
    except (PermissionError, OSError) as e:
        if log_cb: log_cb(f"⚠ Access Denied to $Recycle.Bin: {e}. Run as Administrator.")
        
    return results


def _carve_raw_drive(drive_path: str, log_cb, abort_check, progress_cb) -> List[Dict]:
    """Perform real raw-level file carving by reading the physical drive directly."""
    drive_letter = os.path.splitdrive(drive_path)[0].upper()
    if not drive_letter: 
        if log_cb: log_cb("⚠ Cannot determine drive letter for raw carving.")
        return []
        
    raw_path = f"\\\\.\\{drive_letter}"
    results = []
    
    sigs = {
        b"\xFF\xD8\xFF\xE0": ("JPEG Image", ".jpg"),
        b"\xFF\xD8\xFF\xE1": ("JPEG Image", ".jpg"),
        b"\x89\x50\x4E\x47\x0D\x0A\x1A\x0A": ("PNG Image", ".png"),
        b"%PDF-": ("PDF Document", ".pdf"),
        b"PK\x03\x04": ("ZIP Archive", ".zip")
    }
    
    try:
        with open(raw_path, "rb") as f:
            if log_cb: log_cb(f"[{timestamp()}] Successfully opened raw drive {raw_path} for carving.")
            chunk_size = 1024 * 1024 * 10 # 10 MB chunks
            max_read = 1024 * 1024 * 500  # Cap at 500 MB for demo so it doesn't run forever
            
            bytes_read = 0
            file_idx = 0
            
            # Create a temp dir to store carved files so they can be "recovered"
            temp_dir = os.path.join(tempfile.gettempdir(), "KLDF_Carved")
            os.makedirs(temp_dir, exist_ok=True)
            if log_cb: log_cb(f"[{timestamp()}] Caching carved data to {temp_dir}...")
            
            while bytes_read < max_read:
                if abort_check and abort_check(): break
                
                chunk = f.read(chunk_size)
                if not chunk: break
                
                for sig, (name, ext) in sigs.items():
                    offset = 0
                    while True:
                        idx = chunk.find(sig, offset)
                        if idx == -1: break
                        
                        # Carve a 1MB excerpt of the file data
                        file_data = chunk[idx:idx + 1024*1024] 
                        
                        temp_path = os.path.join(temp_dir, f"carved_header_{file_idx}{ext}")
                        with open(temp_path, "wb") as out:
                            out.write(file_data)
                            
                        results.append({
                            "category": get_file_category(ext),
                            "name": f"Carved_Fragment_{file_idx}{ext}",
                            "path": temp_path,
                            "size": format_size(len(file_data)),
                            "size_bytes": len(file_data),
                            "modified": "Unknown",
                            "probability": "50% (Fragment)",
                            "status": f"Carved offset: {hex(bytes_read + idx)}",
                            "magic_type": name,
                            "extension": ext
                        })
                        
                        file_idx += 1
                        offset = idx + len(sig)
                        
                bytes_read += chunk_size
                if progress_cb: progress_cb(int((bytes_read / max_read) * 100))
                
    except PermissionError:
        if log_cb: log_cb(f"\n[CRITICAL ERROR] Access Denied to {raw_path}.\n>>> YOU MUST RUN THE APPLICATION AS ADMINISTRATOR TO PERFORM RAW SECTOR CARVING. <<<")
    except Exception as e:
        if log_cb: log_cb(f"⚠ Raw Carving Error: {e}")
        
    return results
