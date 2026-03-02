"""
KLDF Suite – Shared File Utilities
Magic-byte detection, file categorization, size formatting
"""
import os
import datetime

# ── File extension categories ─────────────────────────────────────────────
EXT_CATEGORIES = {
    "🖼  Images":      {".jpg",".jpeg",".png",".gif",".bmp",".tiff",".tif",
                        ".raw",".cr2",".nef",".heic",".webp",".ico",".svg",".psd"},
    "📄 Documents":   {".pdf",".doc",".docx",".xls",".xlsx",".ppt",".pptx",
                        ".txt",".rtf",".odt",".ods",".odp",".csv",".xml",".json",".md"},
    "🎬 Videos":      {".mp4",".avi",".mkv",".mov",".wmv",".flv",".webm",
                        ".m4v",".3gp",".ts",".mpg",".mpeg",".vob",".rm"},
    "🎵 Audio":       {".mp3",".wav",".flac",".aac",".ogg",".wma",".m4a",".opus",".mid"},
    "⚙️  Executables": {".exe",".dll",".sys",".bat",".cmd",".msi",".com",
                        ".scr",".ps1",".sh",".bin",".apk",".app"},
    "📦 Archives":    {".zip",".rar",".7z",".tar",".gz",".bz2",".xz",".iso",".cab",".pkg"},
    "💾 Database":    {".db",".sqlite",".sqlite3",".mdf",".ldf",".accdb",".mdb",".sql"},
    "🔑 Keys/Certs":  {".pem",".key",".crt",".cer",".pfx",".p12",".pub",".asc",".gpg"},
    "💻 Code":        {".py",".js",".ts",".html",".css",".java",".cpp",".c",".h",
                        ".cs",".go",".php",".rb",".rs",".swift",".kt"},
    "🗂  Other":      set(),
}

# ── Magic-byte signatures → type label ───────────────────────────────────
MAGIC_SIGNATURES = [
    (b"\xFF\xD8\xFF",        "JPEG Image"),
    (b"\x89PNG\r\n\x1a\n",  "PNG Image"),
    (b"GIF87a",             "GIF Image"),
    (b"GIF89a",             "GIF Image"),
    (b"BM",                 "BMP Image"),
    (b"II*\x00",            "TIFF Image"),
    (b"MM\x00*",            "TIFF Image"),
    (b"%PDF",               "PDF Document"),
    (b"PK\x03\x04",         "ZIP/Office Archive"),
    (b"\xD0\xCF\x11\xE0",   "Legacy Office Document"),
    (b"MZ",                 "Windows Executable (PE)"),
    (b"\x7FELF",            "Linux ELF Executable"),
    (b"Rar!\x1A\x07\x00",   "RAR Archive"),
    (b"Rar!\x1A\x07\x01",   "RAR5 Archive"),
    (b"7z\xBC\xAF\x27\x1C", "7-Zip Archive"),
    (b"\x1F\x8B",           "GZIP Stream"),
    (b"BZh",                "BZIP2 Archive"),
    (b"SQLite format 3",    "SQLite Database"),
    (b"RIFF",               "RIFF Media (AVI/WAV)"),
    (b"\x00\x00\x00\x18ftypmp4", "MP4 Video"),
    (b"\x00\x00\x00\x1Cftyp",   "MP4 Video"),
    (b"fLaC",               "FLAC Audio"),
    (b"OggS",               "OGG Audio/Video"),
    (b"ID3",                "MP3 Audio"),
    (b"\xFF\xFB",           "MP3 Audio"),
    (b"-----BEGIN",         "PEM Certificate/Key"),
]

# Max bytes to read for magic detection
MAGIC_READ_BYTES = 32


def get_file_category(ext: str) -> str:
    """Return display category string for a file extension."""
    ext = ext.lower()
    for cat, exts in EXT_CATEGORIES.items():
        if ext in exts:
            return cat
    return "🗂  Other"


def detect_magic_type(filepath: str) -> str:
    """Read first bytes of file and return detected type string, or empty string."""
    try:
        with open(filepath, "rb") as f:
            header = f.read(MAGIC_READ_BYTES)
        for sig, label in MAGIC_SIGNATURES:
            if header.startswith(sig):
                return label
    except (OSError, PermissionError):
        pass
    return ""


def format_size(size_bytes: int) -> str:
    """Human-readable file size."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 ** 2:
        return f"{size_bytes / 1024:.1f} KB"
    elif size_bytes < 1024 ** 3:
        return f"{size_bytes / 1024**2:.1f} MB"
    else:
        return f"{size_bytes / 1024**3:.2f} GB"


def timestamp() -> str:
    """Return current time as HH:MM:SS.mmm string."""
    return datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
