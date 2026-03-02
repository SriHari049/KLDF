"""
Diagnose log parser failures with real Windows Event, generic, and mixed formats.
"""
import sys
sys.path.insert(0, r'C:\Users\Sm!le\OneDrive\Desktop\KLDF')
from core.log_parser import parse_log_text, infer_log_type, calculate_risk_score

# ── Test 1: Windows Event Viewer TEXT export format (actual format) ──────────
WIN_EVT_TAB = """\
Log Name:\tSecurity
Source:\t\tMicrosoft-Windows-Security-Auditing
Date:\t\t2/28/2026 9:01:23 AM
Event ID:\t4625
Task Category:\tLogon
Level:\t\tInformation
Keywords:\tAudit Failure
User:\t\tN/A
Computer:\tDESKTOP-KLDF
Description:
An account failed to log on.
Subject:
\tSecurity ID:\tSYSTEM
\tAccount Name:\tDESKTOP-KLDF$
Account For Which Logon Failed:
\tSecurity ID:\tNULL SID
\tAccount Name:\tAdministrator
\tAccount Domain:\tDESKTOP-KLDF
Failure Reason:\tUnknown user name or bad password.
Source Network Address:\t192.168.1.105
Source Port:\t\t49823

Log Name:\tSystem
Source:\t\tService Control Manager
Date:\t\t2/28/2026 9:05:44 AM
Event ID:\t7045
Task Category:\tNone
Level:\t\tInformation
Keywords:\tClassic
User:\t\tN/A
Computer:\tDESKTOP-KLDF
Description:
A new service was installed in the system.
Service Name:\tSuspiciousService
Service File Name:\t%systemroot%\\malware.exe

Log Name:\tSecurity
Source:\t\tMicrosoft-Windows-Security-Auditing
Date:\t\t2/28/2026 9:10:00 AM
Event ID:\t4720
Task Category:\tUser Account Management
Level:\t\tInformation
Keywords:\tAudit Success
User:\t\tN/A
Computer:\tDESKTOP-KLDF
Description:
A user account was created.
"""

# ── Test 2: Windows Event Viewer CSV export ──────────────────────────────────
WIN_CSV = """\
"Level","Date and Time","Source","Event ID","Task Category"
"Information","2/28/2026 9:01:23 AM","Security-Auditing","4625","Logon"
"Audit Failure","2/28/2026 9:03:10 AM","Security-Auditing","4625","Logon"
"Audit Failure","2/28/2026 9:03:12 AM","Security-Auditing","4625","Logon"
"Information","2/28/2026 9:05:44 AM","Service Control Manager","7045","None"
"Error","2/28/2026 9:08:00 AM","Application Error","1000","Application Crashing Events"
"Warning","2/28/2026 9:10:00 AM","Disk","7","None"
"""

# ── Test 3: Generic/mixed format ──────────────────────────────────────────────
GENERIC = """\
2026-02-28 09:01:23 ERROR Failed login attempt from 192.168.1.105
2026-02-28 09:02:00 WARNING Multiple authentication failures detected
2026-02-28 09:05:44 INFO New service installed: SuspiciousService
2026-02-28 09:08:00 CRITICAL Application crash detected
2026-02-28 09:10:00 ERROR Unauthorized access attempt
"""

tests = {
    "Windows EVT (tab)": (WIN_EVT_TAB, "windows"),
    "Windows CSV":       (WIN_CSV,     "windows"),
    "Generic":           (GENERIC,     "generic"),
}

for name, (text, lt) in tests.items():
    detected = infer_log_type(text)
    recs = parse_log_text(text, lt)
    parsed = [r for r in recs if r.get("timestamp") or r.get("event_id") or r.get("level")]
    fallback = [r for r in recs if not r.get("timestamp") and not r.get("level")]
    risk = calculate_risk_score(recs)
    print(f"\n=== {name} ===")
    print(f"  Detected type : {detected}")
    print(f"  Total records : {len(recs)}")
    print(f"  Parsed (rich) : {len(parsed)}")
    print(f"  Fallback only : {len(fallback)}")
    print(f"  Risk          : {risk['label']} ({risk['score']}/100)")
    if recs:
        r = recs[0]
        print(f"  Sample rec    : ts={r.get('timestamp','—')} | level={r.get('level','—')} | sev={r.get('severity','—')} | threat={r.get('threat','—')}")
