"""
KLDF Suite - Full Module Test Runner
Run from project root: python tests/run_all_tests.py
"""
import sys, os, traceback, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PyQt5.QtWidgets import QApplication
app = QApplication(sys.argv)

PASS, FAIL, WARN = [], [], []
_start = time.monotonic()

def ok(name):
    PASS.append(name)
    print(f"  [PASS] {name}")

def fail(name, err, loc=""):
    FAIL.append((name, err, loc))
    print(f"  [FAIL] {name}")
    print(f"         {err}")
    if loc: print(f"         {loc}")

def warn(name, msg):
    WARN.append((name, msg))
    print(f"  [WARN] {name}: {msg}")

def run(name, fn):
    try:
        fn()
        ok(name)
    except Exception as e:
        tb = traceback.format_exc().strip().splitlines()
        last = tb[-1]
        loc = next((l.strip() for l in tb if "File" in l and "KLDF" in l and "test" not in l.lower()), "")
        fail(name, last, loc)

# ─────────────────────────────────────────────────────────────────────────────
print("\n" + "="*60)
print("  KLDF SUITE - FULL MODULE TEST")
print("="*60)

# ── SECTION 1: Core Imports ───────────────────────────────────────────────────
print("\n[1/6] Core Module Imports")
run("core.auth",          lambda: __import__('core.auth', fromlist=['LoginDialog','get_current_user','log_action','ROLES']))
run("core.theme",         lambda: __import__('core.theme', fromlist=['THEMES','DARK_FORENSIC']))
run("core.report_engine", lambda: __import__('core.report_engine', fromlist=['generate_pdf']))
run("core.log_parser",    lambda: __import__('core.log_parser', fromlist=['parse_log_text','infer_log_type']))
run("core.utils",         lambda: __import__('core.utils'))

# ── SECTION 2: Feature Module Imports ────────────────────────────────────────
print("\n[2/6] Feature Module Imports")
WIDGETS = [
    ("modules.data_recovery.widget",  "DataRecoveryWidget"),
    ("modules.data_wiping.widget",    "DataWipingWidget"),
    ("modules.cryptography.widget",   "CryptographyWidget"),
    ("modules.log_analyzer.widget",   "LogAnalyzerWidget"),
    ("modules.osint.intel",           "gather_generic_intel"),
    ("modules.osint.widget",          "OSINTWidget"),
    ("modules.reports.widget",        "ReportsWidget"),
    ("modules.settings.widget",       "SettingsWidget"),
]
for mod, cls in WIDGETS:
    run(f"import {cls}", lambda m=mod, c=cls: getattr(__import__(m, fromlist=[c]), c))

# ── SECTION 3: Widget Construction ───────────────────────────────────────────
print("\n[3/6] Widget Construction (UI Build)")
for mod, cls in WIDGETS:
    if "intel" in mod:
        continue
    run(f"build {cls}", lambda m=mod, c=cls: getattr(__import__(m, fromlist=[c]), c)())

# ── SECTION 4: OSINT Intel Engine ────────────────────────────────────────────
print("\n[4/6] OSINT Intelligence Engine")

from modules.osint.intel import (
    gather_ip_intel, gather_domain_intel, gather_email_intel,
    gather_username_intel, gather_hash_intel, gather_url_intel,
    gather_phone_intel, gather_darkweb_intel, gather_generic_intel,
    gather_metadata_intel, validate_ip, validate_email,
)

def chk(d, key, expected):
    v = d.get(key)
    if v != expected:
        raise AssertionError(f"Expected {key}={expected!r}, got {v!r}")

run("validate_ip valid",    lambda: (lambda r: None if r else (_ for _ in ()).throw(AssertionError("Expected True")))(validate_ip("8.8.8.8")))
run("validate_ip invalid",  lambda: (lambda r: None if not r else (_ for _ in ()).throw(AssertionError("Expected False")))(validate_ip("not_ip")))
run("validate_email valid",  lambda: (lambda r: None if r else (_ for _ in ()).throw(AssertionError("Expected True")))(validate_email("test@gmail.com")))
run("validate_email bad",    lambda: (lambda r: None if not r else (_ for _ in ()).throw(AssertionError("Expected False")))(validate_email("notanemail")))

run("hash_intel MD5",    lambda: chk(gather_hash_intel("5d41402abc4b2a76b9719d911017c592"), "hash_type", "MD5"))
run("hash_intel SHA256", lambda: chk(gather_hash_intel("a"*64), "hash_type", "SHA-256"))
run("hash_intel SHA1",   lambda: chk(gather_hash_intel("a"*40), "hash_type", "SHA-1"))

run("phone_intel India",     lambda: chk(gather_phone_intel("+919876543210"), "country", "India"))
run("phone_intel US",        lambda: chk(gather_phone_intel("+15551234567"),    "country", "US/Canada"))
run("phone_intel invalid",   lambda: chk(gather_phone_intel("invalid"), "valid_format", False))

run("email_intel format",    lambda: chk(gather_email_intel("admin@gmail.com"), "format_valid", True))
run("email_intel disposable",lambda: chk(gather_email_intel("x@mailinator.com"), "disposable", True))
run("email_intel gravatar",  lambda: (lambda d: None if d.get("gravatar_url","").startswith("https://") else (_ for _ in ()).throw(AssertionError("No gravatar URL")))(gather_email_intel("test@gmail.com")))
run("email_intel bad format",lambda: chk(gather_email_intel("notanemail"), "error", "Invalid email format"))

run("url_intel domain",      lambda: chk(gather_url_intel("https://example.com/path"), "domain", "example.com"))
run("url_intel scheme",      lambda: chk(gather_url_intel("https://example.com"), "scheme", "https"))
run("url_intel shortener",   lambda: (lambda d: None if d.get("is_suspicious") else (_ for _ in ()).throw(AssertionError("Should flag shortener")))(gather_url_intel("https://bit.ly/test")))
run("url_intel IP-based",    lambda: (lambda d: None if d.get("is_suspicious") else (_ for _ in ()).throw(AssertionError("Should flag IP URL")))(gather_url_intel("http://192.168.1.1/admin")))

run("darkweb_intel type",    lambda: chk(gather_darkweb_intel("password leak"), "type", "Dark Web"))
run("darkweb_intel risk",    lambda: (lambda d: None if d.get("risk") in ("HIGH","MEDIUM") else (_ for _ in ()).throw(AssertionError(f"Unexpected risk {d.get('risk')}")))(gather_darkweb_intel("breach dump")))
run("darkweb_intel links",   lambda: (lambda d: None if d.get("intel_links") else (_ for _ in ()).throw(AssertionError("No intel links")))(gather_darkweb_intel("test")))

run("generic IP loopback",   lambda: chk(gather_generic_intel("IP Address","127.0.0.1"), "is_loopback", True))
run("generic IP private",    lambda: chk(gather_generic_intel("IP Address","192.168.1.1"), "is_private", True))
run("generic Hash",          lambda: chk(gather_generic_intel("Hash","5d41402abc4b2a76b9719d911017c592"), "hash_type", "MD5"))
run("generic Phone",         lambda: chk(gather_generic_intel("Phone","+919876543210"), "country", "India"))
run("generic Email",         lambda: chk(gather_generic_intel("Email","test@gmail.com"), "format_valid", True))

run("metadata nonexistent",  lambda: chk(gather_metadata_intel("C:/nonexistent/file.jpg"), "error", "File not found"))

# ── SECTION 5: Log Parser ─────────────────────────────────────────────────────
print("\n[5/6] Log Parser")
from core.log_parser import parse_log_text, infer_log_type

SAMPLE_GENERIC = "\n".join([
    "2024-01-01 12:00:00 ERROR Failed login attempt from 1.2.3.4",
    "2024-01-01 12:01:00 WARNING Suspicious access detected",
    "2024-01-01 12:02:00 INFO User admin logged in",
    "2024-01-01 12:03:00 CRITICAL SQL injection attempt from 5.6.7.8",
])
SAMPLE_FIREWALL = "\n".join([
    "Jan  1 10:00:00 fw DENY IN=eth0 SRC=1.2.3.4 DST=192.168.1.1 PROTO=TCP DPT=22",
    "Jan  1 10:01:00 fw ALLOW IN=eth0 SRC=10.0.0.1 DST=192.168.1.1 PROTO=TCP DPT=80",
    "Jan  1 10:02:00 fw DENY IN=eth0 SRC=5.6.7.8 DST=192.168.1.1 PROTO=TCP DPT=3389",
])
SAMPLE_APACHE = "\n".join([
    '192.168.1.10 - - [01/Jan/2024:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 1024',
    '10.0.0.5 - - [01/Jan/2024:10:01:00 +0000] "POST /admin HTTP/1.1" 403 512',
    '5.6.7.8 - - [01/Jan/2024:10:02:00 +0000] "GET /../../../etc/passwd HTTP/1.1" 404 256',
])

run("infer_type generic",   lambda: (lambda t: None if t else (_ for _ in ()).throw(AssertionError("Empty type")))(infer_log_type(SAMPLE_GENERIC)))
run("infer_type firewall",  lambda: (lambda t: None if t else (_ for _ in ()).throw(AssertionError("Empty type")))(infer_log_type(SAMPLE_FIREWALL)))
run("infer_type apache",    lambda: (lambda t: None if t else (_ for _ in ()).throw(AssertionError("Empty type")))(infer_log_type(SAMPLE_APACHE)))

run("parse generic > 0 records", lambda: (lambda r: None if len(r)>0 else (_ for _ in ()).throw(AssertionError(f"Got {len(r)} records")))(parse_log_text(SAMPLE_GENERIC, "generic")))
run("parse firewall > 0 records",lambda: (lambda r: None if len(r)>0 else (_ for _ in ()).throw(AssertionError(f"Got {len(r)} records")))(parse_log_text(SAMPLE_FIREWALL, "firewall")))
run("parse apache > 0 records",  lambda: (lambda r: None if len(r)>0 else (_ for _ in ()).throw(AssertionError(f"Got {len(r)} records")))(parse_log_text(SAMPLE_APACHE, "apache")))

run("parse records have severity", lambda: (lambda r: None if r and r[0].get("severity") else (_ for _ in ()).throw(AssertionError("No severity field")))(parse_log_text(SAMPLE_GENERIC,"generic")))
run("parse fields complete",       lambda: (lambda r: None if all(k in r[0] for k in ["timestamp","severity","src_ip","raw","threat","message"]) else (_ for _ in ()).throw(AssertionError(f"Missing keys in {list(r[0].keys())}")))(parse_log_text(SAMPLE_GENERIC,"generic")))

# ── SECTION 6: Main Window ───────────────────────────────────────────────────
print("\n[6/6] Main Application Window")

def _build_main():
    import core.auth as _au
    # Inject a test user directly into the session dict
    _au._SESSION = {"username":"test","full_name":"Test User","role":"admin","password":"x"}
    from main import KLDFMainWindow
    w = KLDFMainWindow()
    required = ["stack","header","sidebar","mod_header","welcome"]
    missing  = [a for a in required if not hasattr(w, a)]
    if missing:
        raise AssertionError(f"Missing attrs: {missing}")
    # Test module lazy loading
    w._on_module_select("osint")
    w._on_module_select("log_analyzer")
    w._on_module_select("cryptography")
    w._go_home()

run("KLDFMainWindow build + navigation", _build_main)

# ── RESULTS ──────────────────────────────────────────────────────────────────
elapsed = time.monotonic() - _start
print("\n" + "="*60)
print(f"  RESULTS: {len(PASS)} PASSED  |  {len(FAIL)} FAILED  |  {len(WARN)} WARNINGS")
print(f"  Time: {elapsed:.1f}s")
print("="*60)

if FAIL:
    print("\n  FAILURES:")
    for n, e, loc in FAIL:
        print(f"    [X] {n}")
        print(f"        {e}")
        if loc: print(f"        {loc}")
else:
    print("\n  ALL MODULES WORKING PERFECTLY!")

if WARN:
    print("\n  WARNINGS:")
    for n, m in WARN:
        print(f"    [!] {n}: {m}")

sys.exit(0 if not FAIL else 1)
