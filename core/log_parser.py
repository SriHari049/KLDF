"""
KLDF Suite – Standalone Log Parser (testable, no Qt dependency)
Parses firewall, web server, syslog, database, Windows Event, and generic logs.
Supports real-time file tailing via LogTailer.

v2 – Completely rewritten with multi-format timestamp support,
     Windows Event Viewer multi-line block parser, CSV parser,
     and a universal fallback that ALWAYS extracts something useful.
"""
import re
import os
import time
import datetime
import threading
from collections import Counter, defaultdict
from typing import List, Dict, Optional, Callable

__all__ = [
    "parse_log_text", "infer_log_type", "calculate_risk_score",
    "LogTailer", "extract_top_ips", "extract_timeline",
]

# ── Universal timestamp patterns (ordered best → worst match) ────────────────
_TS_PATTERNS = [
    # ISO: 2026-02-28 14:00:00  /  2026-02-28T14:00:00
    re.compile(r"\b(\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2})\b"),
    # US with AM/PM: 2/28/2026 9:01:23 AM  /  02/28/2026 09:01:23 PM
    re.compile(r"\b(\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}(?:\s*[AP]M)?)\b", re.I),
    # Syslog: Feb 28 14:00:00  /  Feb  1 09:00:00
    re.compile(r"\b([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b"),
    # Date only: 2026-02-28 / 2026/02/28
    re.compile(r"\b(\d{4}[-/]\d{2}[-/]\d{2})\b"),
    # Apache bracket: [28/Feb/2026:14:00:00 +0530]
    re.compile(r"\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}\s*[+-]\d{4})\]"),
]

# ── Compiled single-line patterns ────────────────────────────────────────────
_PATTERNS = {
    "firewall": re.compile(
        r"(?P<timestamp>\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2})"
        r".*?(?:SRC=|source[=:\s]+)?(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
        r".*?(?:DST=|dest(?:ination)?[=:\s]+)?(?P<dst_ip>\d{1,3}(?:\.\d{1,3}){3})"
        r".*?(?:DPT=|DPORT=|port[=:\s]+)?(?P<port>\d{1,5})"
        r".*?(?:PROTO=)?(?P<protocol>TCP|UDP|ICMP|ESP|GRE)"
        r".*?(?P<action>ACCEPT|DROP|REJECT|BLOCK|DENY|ALLOW)",
        re.IGNORECASE,
    ),
    "web": re.compile(
        r'(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})'
        r'\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]'
        r'\s+"(?P<method>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(?P<path>\S+)'
        r'.*?"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)',
        re.IGNORECASE,
    ),
    "syslog": re.compile(
        r"(?P<timestamp>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
        r"\s+(?P<host>\S+)"
        r"\s+(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?:"
        r"\s+(?P<message>.+)",
        re.IGNORECASE,
    ),
    "database": re.compile(
        r"(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"
        r".*?(?P<level>ERROR|WARN(?:ING)?|INFO|DEBUG|FATAL|CRITICAL)"
        r".*?(?P<message>.{3,120})",
        re.IGNORECASE,
    ),
    "generic": re.compile(
        r"(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"
        r".*?(?P<level>ERROR|WARN(?:ING)?|INFO|DEBUG|CRITICAL|NOTICE|FAIL|FATAL)"
        r"(?P<message>.*)",
        re.IGNORECASE,
    ),
}

# ── Windows Event block field patterns ───────────────────────────────────────
_WIN_DATE_RE    = re.compile(r"^Date:[\t ]+(.+)$", re.I | re.M)
_WIN_EVENTID_RE = re.compile(r"^Event ID:[\t ]+(\d+)$", re.I | re.M)
_WIN_LEVEL_RE   = re.compile(r"^Level:[\t ]+(.+)$", re.I | re.M)
_WIN_SOURCE_RE  = re.compile(r"^Source:[\t ]+(.+)$", re.I | re.M)
_WIN_COMPUTER_RE= re.compile(r"^Computer:[\t ]+(.+)$", re.I | re.M)
_WIN_KEYWORDS_RE= re.compile(r"^Keywords:[\t ]+(.+)$", re.I | re.M)
_WIN_DESC_RE    = re.compile(r"^Description:\s*\n(.*?)(?=\nLog Name:|\Z)", re.I | re.M | re.S)
_WIN_IP_RE      = re.compile(r"(?:Source Network Address|Network Address|IP Address)[\t :]+(\d{1,3}(?:\.\d{1,3}){3})", re.I)
_WIN_USER_RE    = re.compile(r"Account Name:[\t ]+([^\r\n\t]+)", re.I)

# ── Windows CSV column patterns ───────────────────────────────────────────────
_CSV_HEADER_RE  = re.compile(r'"?level"?,\s*"?date', re.I)

# ── Threat signature patterns ─────────────────────────────────────────────────
_THREAT_PATTERNS = [
    (re.compile(r"sql\s*injection|;\s*drop\s+table|union\s+select|1\s*=\s*1|exec\s*\(", re.I), "SQL Injection"),
    (re.compile(r"<script|javascript:|onerror\s*=|onload\s*=|alert\s*\(|xss", re.I), "XSS Attempt"),
    (re.compile(r"\.\./|\.\.\\|%2e%2e|directory\s+traversal", re.I), "Path Traversal"),
    (re.compile(r"cmd\.exe|/bin/sh|/bin/bash|powershell|eval\s*\(|exec\s*\(", re.I), "Command Injection"),
    (re.compile(r"(brute.?force|password\s+guess|multiple.{1,15}fail|repeated.{1,15}fail)", re.I), "Brute Force"),
    (re.compile(r"(port.?scan|nmap|masscan|syn.?flood|half.?open)", re.I), "Port Scan"),
    (re.compile(r"(ransomware|encrypt.*files|\.locked|\.crypt|ransom)", re.I), "Ransomware"),
    (re.compile(r"(unauthorized|privilege.?escalat|sudo.+FAILED|runas)", re.I), "Privilege Escalation"),
    (re.compile(r"(ddos|denial.?of.?service|flood|amplificat)", re.I), "DDoS"),
    (re.compile(r"(malware|trojan|rootkit|backdoor|beacon|reverse.?shell)", re.I), "Malware"),
    (re.compile(r"(phishing|credential.?harvest|fake.?login)", re.I), "Phishing"),
    (re.compile(r"(lateral.?move|mimikatz|pass.?the.?hash|kerberoast)", re.I), "Lateral Movement"),
]

# ── Windows Event IDs → threat/level mapping ──────────────────────────────────
_WIN_EVENT_MAP = {
    # Authentication
    "4625": ("Brute Force",            "HIGH",     "Failed logon attempt"),
    "4648": ("Privilege Escalation",   "HIGH",     "Logon with explicit credentials"),
    "4649": ("Lateral Movement",       "HIGH",     "Replay attack detected"),
    "4719": ("Privilege Escalation",   "CRITICAL", "System audit policy changed"),
    "4720": ("Privilege Escalation",   "HIGH",     "User account created"),
    "4722": ("Privilege Escalation",   "MEDIUM",   "User account enabled"),
    "4724": ("Privilege Escalation",   "MEDIUM",   "Password reset attempt"),
    "4728": ("Privilege Escalation",   "HIGH",     "Member added to security-enabled global group"),
    "4732": ("Privilege Escalation",   "HIGH",     "Member added to local admin group"),
    "4740": ("Brute Force",            "HIGH",     "User account locked out"),
    "4756": ("Privilege Escalation",   "HIGH",     "Member added to universal security group"),
    "4767": ("Brute Force",            "MEDIUM",   "User account unlocked"),
    "4771": ("Brute Force",            "HIGH",     "Kerberos pre-auth failed"),
    "4776": ("Brute Force",            "HIGH",     "NTLM authentication failed"),
    # Process & Service
    "4688": ("Command Injection",      "MEDIUM",   "New process created"),
    "4697": ("Malware",                "HIGH",     "Service installed in system"),
    "7045": ("Malware",                "HIGH",     "New service installed"),
    "7034": ("Malware",                "HIGH",     "Service terminated unexpectedly"),
    # Object access
    "4663": ("Privilege Escalation",   "MEDIUM",   "Object access attempt"),
    "4670": ("Privilege Escalation",   "MEDIUM",   "Object permissions changed"),
    # Network
    "5140": ("Lateral Movement",       "MEDIUM",   "Network share accessed"),
    "5145": ("Lateral Movement",       "HIGH",     "Network share checked for access"),
    "5156": ("Port Scan",              "LOW",      "Firewall allowed connection"),
    "5157": ("Port Scan",              "MEDIUM",   "Firewall blocked connection"),
    # Audit policy
    "1102": ("Privilege Escalation",   "CRITICAL", "Audit log cleared"),
    "4616": ("Privilege Escalation",   "HIGH",     "System time changed"),
    # PowerShell
    "4103": ("Command Injection",      "HIGH",     "PowerShell pipeline execution"),
    "4104": ("Command Injection",      "HIGH",     "PowerShell script block logging"),
    # Logon types
    "4624": ("",                       "LOW",      "Successful logon"),
    "4634": ("",                       "INFO",     "Logoff"),
    "4647": ("",                       "INFO",     "User initiated logoff"),
}

# High-risk ports
_HIGH_RISK_PORTS = {
    "22": "SSH", "23": "Telnet", "3389": "RDP", "445": "SMB",
    "1433": "MSSQL", "3306": "MySQL", "5432": "PostgreSQL",
    "6379": "Redis", "27017": "MongoDB", "21": "FTP",
    "4444": "Common Backdoor", "5555": "Common Backdoor",
    "8080": "Proxy/Alt-HTTP", "8443": "Alt-HTTPS",
}

# ── Threat detection: ONE combined regex = 1 scan instead of 12 per line ──────
_THREAT_RE = re.compile(
    r"(?P<sql>sql\s*injection|;\s*drop\s+table|union\s+select)"
    r"|(?P<xss><script|javascript:|onerror\s*=|onload\s*=|alert\s*\()"
    r"|(?P<path>\.\./|\.\.\\|%2e%2e|directory\s+traversal)"
    r"|(?P<cmd>cmd\.exe|/bin/(?:sh|bash)|\bpowershell\b)"
    r"|(?P<brute>brute.?force|password\s+guess|multiple.{1,15}fail)"
    r"|(?P<portscan>port.?scan|\bnmap\b|masscan|syn.?flood)"
    r"|(?P<ransom>ransomware|\.locked|\.crypt|\bransom\b)"
    r"|(?P<privesc>privilege.?escalat|sudo.+FAILED|\brunas\b)"
    r"|(?P<ddos>\bddos\b|denial.?of.?service|amplificat)"
    r"|(?P<malware>\bmalware\b|\btrojan\b|rootkit|backdoor|beacon)"
    r"|(?P<phish>phishing|credential.?harvest|fake.?login)"
    r"|(?P<lateral>lateral.?move|mimikatz|pass.?the.?hash|kerberoast)",
    re.IGNORECASE,
)
_THREAT_LABEL = {
    "sql":      "SQL Injection",
    "xss":      "XSS Attempt",
    "path":     "Path Traversal",
    "cmd":      "Command Injection",
    "brute":    "Brute Force",
    "portscan": "Port Scan",
    "ransom":   "Ransomware",
    "privesc":  "Privilege Escalation",
    "ddos":     "DDoS",
    "malware":  "Malware",
    "phish":    "Phishing",
    "lateral":  "Lateral Movement",
}


_SEVERITY_KEYWORDS = {
    "CRITICAL": ["critical", "fatal", "emergency", "crit", "ransomware",
                 "rootkit", "audit log cleared", "1102"],
    "HIGH":     ["error", "fail", "attack", "breach", "intrusion", "block",
                 "drop", "reject", "denied", "unauthorized", "exploit",
                 "malware", "trojan", "injection", "traversal", "backdoor",
                 "brute", "audit failure", "4625", "4740", "4771"],
    "MEDIUM":   ["warn", "warning", "invalid", "refused", "bad", "timeout",
                 "retry", "forbidden", "401", "403", "500", "scan", "probe",
                 "locked out", "4688"],
    "LOW":      ["info", "notice", "accepted", "allow", "success", "ok",
                 "200", "201", "redirect", "4624"],
    "INFO":     ["debug", "trace", "verbose"],
}

_STATUS_SEVERITY = {"5": "HIGH", "4": "MEDIUM", "3": "LOW", "2": "LOW", "1": "INFO"}


# ─────────────────────────────────────────────────────────────────────────────
def infer_log_type(raw_text: str) -> str:
    """Guess log type from first 60 non-empty lines."""
    sample = "\n".join(line for line in raw_text.splitlines()[:60] if line.strip())

    # Windows Event Viewer exports (tab or CSV)
    if re.search(r"Log Name:|Event ID:|Microsoft-Windows", sample, re.I):
        return "windows_evtx"
    if re.search(r'"?level"?,\s*"?date.*?event.?id', sample, re.I):
        return "windows_csv"
    if re.search(r"SRC=|DST=|DPT=|PROTO=|IPTABLES|iptables", sample, re.I):
        return "firewall"
    if re.search(r'"GET |"POST |"PUT |"DELETE ', sample, re.I):
        return "web"
    if re.search(r"\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\w+\s+\w+(\[\d+\])?:", sample):
        return "syslog"
    if re.search(r"SELECT|INSERT|UPDATE|DELETE|COMMIT|DEADLOCK", sample, re.I):
        return "database"
    return "generic"


# ── Fast firewall KV-extractor (avoids slow lazy-wildcard regex) ──────────────
_FW_TS_RE  = re.compile(r"^(\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2})")
_FW_IP_RE  = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_FW_ACT_RE = re.compile(r"\b(ACCEPT|DROP|REJECT|BLOCK|DENY|ALLOW)\b", re.I)
_FW_PRO_RE = re.compile(r"\b(TCP|UDP|ICMP|ESP|GRE)\b", re.I)


def _parse_firewall_fast(raw_text: str) -> List[Dict]:
    """
    Fast split-based firewall parser for SRC=/DST=/DPT=/PROTO= style logs.
    ~5x faster than regex for large files.
    """
    threat_p = _detect_threat
    records: List[Dict] = []
    append   = records.append

    for raw_line in raw_text.splitlines():
        if not raw_line or raw_line.isspace():
            continue
        line = raw_line.strip()

        # Timestamp — first 19 chars if ISO
        ts = line[:19] if len(line) >= 19 and line[4] in "-/" else ""
        if not ts:
            m = _FW_TS_RE.match(line)
            ts = m.group(1) if m else ""

        # Fast KV extraction (split on spaces, then on '=')
        kv: Dict[str, str] = {}
        for token in line.split():
            if "=" in token:
                k, _, v = token.partition("=")
                kv[k.upper()] = v

        src_ip   = kv.get("SRC", "")
        dst_ip   = kv.get("DST", "")
        port     = kv.get("DPT", kv.get("DPORT", kv.get("PORT", "")))
        protocol = kv.get("PROTO", "")

        # Action — not always a KV pair, scan end of line
        act_m  = _FW_ACT_RE.search(line)
        action = act_m.group(1).upper() if act_m else ""

        # Protocol fallback if not a KV pair
        if not protocol:
            pro_m = _FW_PRO_RE.search(line)
            protocol = pro_m.group(1).upper() if pro_m else ""

        # Severity
        if action in ("DROP","REJECT","BLOCK","DENY"):
            sev = "HIGH"
        elif action in ("ACCEPT","ALLOW"):
            sev = "LOW"
        else:
            sev = "INFO"

        threat = threat_p(line)
        if port and port in _HIGH_RISK_PORTS and not threat:
            threat = f"High-Risk Port ({_HIGH_RISK_PORTS[port]})"

        append({
            "timestamp": ts, "src_ip": src_ip, "dst_ip": dst_ip,
            "port": port, "protocol": protocol, "action": action,
            "status": "", "method": "", "path": "", "level": "", "message": "",
            "severity": sev, "threat": threat, "raw": line,
        })

    return records


# ─────────────────────────────────────────────────────────────────────────────
# Pre-processor: joins wrapped/split log lines into complete single-line events
# ─────────────────────────────────────────────────────────────────────────────
_TS_START_RE = re.compile(
    r"^\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}"   # ISO timestamp at start
    r"|^\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}"          # US timestamp at start
    r"|^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"            # Syslog timestamp
    r"|^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",            # IP address at start
    re.IGNORECASE,
)
# Pattern to detect an embedded timestamp WITHIN a line (means a new event starts mid-line)
_TS_MID_RE = re.compile(
    r"(?<!\d)(\d{4}-\d{2}-\d{2}\s\d{2}:\d{2}:\d{2})"
    r"|(\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2})",
    re.IGNORECASE,
)
# Header/separator lines to remove
_HEADER_RE = re.compile(
    r"^[=\-\*\#\~\s]{5,}|^={3,}|^\-{3,}|^END OF|^START OF|^LOG DATASET|^KLDF SUITE",
    re.IGNORECASE,
)


def _preprocess_text(raw_text: str) -> str:
    """
    Normalise log text so that each logical event is on its own line.

    Handles these real-world formats:
    1. Events wrapped across multiple lines (your kldf_sample_logs.txt format)
    2. Multiple events concatenated on one line (common in copy-paste exports)
    3. Header/section separator lines mixed with data
    """
    if not raw_text:
        return raw_text

    # Step 1: Split events that are concatenated on one line
    # e.g. "...ACTION=ALLOW 2026-02-27 09:14:25 FIREWALL BLOCK SRC=..."
    # Insert a newline before each embedded timestamp
    def _split_embedded_ts(line: str) -> List[str]:
        """Split a long line at embedded timestamps."""
        parts = _TS_MID_RE.split(line)
        if len(parts) <= 1:
            return [line]
        # Re-join split groups (the regex split leaves capture groups as separate items)
        result = []
        i = 0
        while i < len(parts):
            chunk = parts[i]
            if chunk is None:
                i += 1
                continue
            # If next items are from capture groups, they belong to the next event
            if chunk.strip():
                result.append(chunk.strip())
            i += 1
        return result if result else [line]

    # Step 2: Process line by line
    lines = raw_text.splitlines()
    normalised: List[str] = []
    current_event: List[str] = []

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            # Blank line = flush current event
            if current_event:
                normalised.append(" ".join(current_event))
                current_event = []
            continue

        # Skip pure header/separator lines
        if _HEADER_RE.match(line) and not _TS_MID_RE.search(line):
            if current_event:
                normalised.append(" ".join(current_event))
                current_event = []
            continue

        # Check if this line starts a new logical event
        starts_new = bool(_TS_START_RE.match(line))

        # Also check if there are multiple embedded timestamps in the line
        ts_matches = list(_TS_MID_RE.finditer(line))

        if len(ts_matches) > 1:
            # Multiple timestamps in one line → split at each one
            if current_event:
                normalised.append(" ".join(current_event))
                current_event = []
            # Split line at timestamp boundaries
            last_end = 0
            for m in ts_matches:
                # Everything before this timestamp belongs to the previous event
                before = line[last_end:m.start()].strip()
                if before:
                    normalised.append(before)
                last_end = m.start()
            normalised.append(line[last_end:].strip())
            continue

        if starts_new and current_event:
            # New event starts — flush previous
            normalised.append(" ".join(current_event))
            current_event = [line]
        elif current_event:
            # Continuation line — append to current event
            current_event.append(line)
        else:
            # No current event in progress
            current_event = [line]

    # Flush remaining
    if current_event:
        normalised.append(" ".join(current_event))

    return "\n".join(normalised)


# ─────────────────────────────────────────────────────────────────────────────
def parse_log_text(raw_text: str, log_type: str = "generic") -> List[Dict]:
    """
    Parse raw log text into a list of record dicts.
    Handles single-line and multi-line (Windows Event Viewer) formats.
    Auto-normalises wrapped/split lines before parsing.
    """
    # Windows block-format — do NOT pre-process (multi-line is intentional)
    if log_type in ("windows_evtx", "windows"):
        if re.search(r"Log Name:|Event ID:", raw_text, re.I):
            return _parse_windows_evtx_blocks(raw_text)
        if re.search(r'"?level"?,', raw_text[:200], re.I):
            return _parse_windows_csv(raw_text)

    if log_type == "windows_csv":
        return _parse_windows_csv(raw_text)

    # For all single-line formats: pre-process to join wrapped lines first
    normalised = _preprocess_text(raw_text)

    # Firewall: use fast split-based parser
    if log_type == "firewall":
        return _parse_firewall_fast(normalised)

    # All other types: single-line parser
    return _parse_single_line(normalised, log_type)




# ── Windows Event Viewer multi-line block parser ──────────────────────────────
def _parse_windows_evtx_blocks(raw_text: str) -> List[Dict]:
    """Split text into per-event blocks at 'Log Name:' boundaries."""
    # Split on blank line followed by 'Log Name:' OR at 'Log Name:' itself
    blocks = re.split(r"\n(?=Log Name:)", raw_text, flags=re.I)
    records = []

    for block in blocks:
        block = block.strip()
        if not block:
            continue

        rec: Dict = {}

        # Date/timestamp
        m = _WIN_DATE_RE.search(block)
        if m:
            rec["timestamp"] = _normalise_timestamp(m.group(1).strip())
        else:
            rec["timestamp"] = ""

        # Event ID
        m = _WIN_EVENTID_RE.search(block)
        rec["event_id"] = m.group(1).strip() if m else ""

        # Level
        m = _WIN_LEVEL_RE.search(block)
        rec["level"] = m.group(1).strip() if m else ""

        # Source / process
        m = _WIN_SOURCE_RE.search(block)
        rec["process"] = m.group(1).strip() if m else ""

        # Computer / host
        m = _WIN_COMPUTER_RE.search(block)
        rec["host"] = m.group(1).strip() if m else ""

        # Keywords
        m = _WIN_KEYWORDS_RE.search(block)
        rec["keywords"] = m.group(1).strip() if m else ""

        # Description (first 200 chars)
        m = _WIN_DESC_RE.search(block)
        desc = m.group(1).strip()[:200] if m else ""
        rec["message"] = desc or block.replace("\n", " ")[:120]

        # Source IP buried in description
        m = _WIN_IP_RE.search(block)
        rec["src_ip"] = m.group(1).strip() if m else ""
        rec["dst_ip"] = ""
        rec["port"] = ""
        rec["protocol"] = ""
        rec["action"] = ""
        rec["status"] = ""
        rec["method"] = ""
        rec["path"] = ""

        # Event-ID → threat + severity override
        eid = rec["event_id"]
        evt_info = _WIN_EVENT_MAP.get(eid, ("", "", ""))
        rec["threat"]   = evt_info[0]
        base_sev        = evt_info[1]
        if not rec["message"] and evt_info[2]:
            rec["message"] = evt_info[2]

        # Refine severity from level + keywords
        if not base_sev:
            base_sev = _win_level_to_severity(rec["level"], rec.get("keywords", ""))
        # But always check description for additional threats
        descr_threat = _detect_threat(rec["message"])
        if descr_threat and not rec["threat"]:
            rec["threat"] = descr_threat
        if descr_threat:
            base_sev = "HIGH"  # Threat in description → always HIGH

        rec["severity"] = base_sev or _infer_severity(rec, block)
        rec["raw"] = block[:200].replace("\n", " | ")
        records.append(rec)

    return records


# ── Windows Event Viewer CSV parser ───────────────────────────────────────────
def _parse_windows_csv(raw_text: str) -> List[Dict]:
    """Parse Windows Event Viewer CSV export."""
    import csv, io

    records = []
    lines = raw_text.splitlines()
    if not lines:
        return records

    try:
        reader = csv.DictReader(io.StringIO(raw_text), skipinitialspace=True)
        for row in reader:
            # Normalise keys (strip quotes/whitespace)
            row = {k.strip().strip('"').lower().replace(" ", "_"): v.strip().strip('"')
                   for k, v in row.items() if k}

            rec: Dict = {}
            # Try common column names
            ts_raw = (row.get("date_and_time") or row.get("date") or
                      row.get("time") or row.get("timestamp") or "")
            rec["timestamp"] = _normalise_timestamp(ts_raw)
            rec["level"]     = row.get("level", "")
            rec["event_id"]  = row.get("event_id", row.get("eventid", ""))
            rec["process"]   = row.get("source", row.get("task_category", ""))
            rec["message"]   = row.get("description", row.get("message", ""))[:200]
            rec["src_ip"]    = ""
            rec["dst_ip"]    = ""
            rec["port"]      = ""
            rec["protocol"]  = ""
            rec["action"]    = ""
            rec["status"]    = ""
            rec["method"]    = ""
            rec["path"]      = ""
            rec["host"]      = row.get("computer", "")
            rec["keywords"]  = row.get("keywords", "")

            eid = rec["event_id"]
            evt_info = _WIN_EVENT_MAP.get(eid, ("", "", ""))
            rec["threat"] = evt_info[0]
            base_sev = evt_info[1] if evt_info[1] else _win_level_to_severity(rec["level"], rec["keywords"])

            desc_threat = _detect_threat(str(row))
            if desc_threat and not rec["threat"]:
                rec["threat"] = desc_threat

            rec["severity"] = base_sev or _infer_severity(rec, str(row))
            rec["raw"] = " | ".join(f"{k}={v}" for k, v in row.items())[:160]
            records.append(rec)
    except Exception as e:
        # Fallback: line by line
        for line in lines[1:]:
            if line.strip():
                records.append(_fallback_record(line))

    return records


# ── Pre-compiled fast-path severity helpers ──────────────────────────────────
_SEV_FAST_RE = re.compile(
    r"\b(CRITICAL|FATAL|EMERGENCY|ERROR|FAILURE|FAILED|FAIL|ATTACK|BREACH"
    r"|INTRUSION|DROP|REJECT|BLOCK|DENY|EXPLOIT|MALWARE|TROJAN|INJECTION"
    r"|TRAVERSAL|BACKDOOR|BRUTE|WARNING|WARN|INVALID|REFUSED|TIMEOUT"
    r"|FORBIDDEN|SCAN|PROBE|INFO|NOTICE|ACCEPTED|ACCEPT|ALLOWED|ALLOW"
    r"|SUCCESS|DEBUG|TRACE)\b",
    re.IGNORECASE,
)
_SEV_MAP = {
    "CRITICAL":"CRITICAL","FATAL":"CRITICAL","EMERGENCY":"CRITICAL",
    "ERROR":"HIGH","FAILURE":"HIGH","FAILED":"HIGH","FAIL":"HIGH",
    "ATTACK":"HIGH","BREACH":"HIGH","INTRUSION":"HIGH","DROP":"HIGH",
    "REJECT":"HIGH","BLOCK":"HIGH","DENY":"HIGH","EXPLOIT":"HIGH",
    "MALWARE":"HIGH","TROJAN":"HIGH","INJECTION":"HIGH",
    "TRAVERSAL":"HIGH","BACKDOOR":"HIGH","BRUTE":"HIGH",
    "WARNING":"MEDIUM","WARN":"MEDIUM","INVALID":"MEDIUM",
    "REFUSED":"MEDIUM","TIMEOUT":"MEDIUM","FORBIDDEN":"MEDIUM",
    "SCAN":"MEDIUM","PROBE":"MEDIUM",
    "INFO":"LOW","NOTICE":"LOW","ACCEPTED":"LOW","ACCEPT":"LOW",
    "ALLOWED":"LOW","ALLOW":"LOW","SUCCESS":"LOW",
    "DEBUG":"INFO","TRACE":"INFO",
}


# ── Single-line parser (firewall / web / syslog / generic) — FAST VERSION ────
def _parse_single_line(raw_text: str, log_type: str) -> List[Dict]:
    pattern  = _PATTERNS.get(log_type, _PATTERNS["generic"])
    p_search = pattern.search        # local binding — avoids repeated attr lookup
    threat_p = _detect_threat
    records: List[Dict] = []
    append   = records.append

    for raw_line in raw_text.splitlines():
        if not raw_line or raw_line.isspace():
            continue
        line = raw_line.strip()

        m = p_search(line)
        if m:
            gd = m.groupdict()
            ts       = gd.get("timestamp") or ""
            src_ip   = gd.get("src_ip")    or ""
            dst_ip   = gd.get("dst_ip")    or ""
            port     = gd.get("port")      or ""
            protocol = gd.get("protocol")  or ""
            action   = gd.get("action")    or ""
            status   = gd.get("status")    or ""
            method   = gd.get("method")    or ""
            path     = gd.get("path")      or ""
            level    = gd.get("level")     or ""
            msg      = gd.get("message")   or ""
        else:
            ts = src_ip = dst_ip = port = protocol = action = \
                 status = method = path = level = msg = ""
            # Fast ISO-timestamp early exit (avoids regex for most firewall/generic lines)
            if len(line) >= 19 and line[4] in "-/" and line[7] in "-/":
                ts = line[:19].replace("T", " ")
            else:
                for ts_pat in _TS_PATTERNS:
                    tm = ts_pat.search(line)
                    if tm:
                        ts = _normalise_timestamp(tm.group(1))
                        break

        # Fast severity: single regex scan instead of nested keyword loops
        sev = "INFO"
        if action:
            au = action.upper()
            if au in ("DROP","REJECT","BLOCK","DENY"):
                sev = "HIGH"
            elif au in ("ACCEPT","ALLOW"):
                sev = "LOW"
        elif status:
            if status in ("401","403","407"):
                sev = "HIGH"
            else:
                sev = _STATUS_SEVERITY.get(status[0], "INFO")
        else:
            sm = _SEV_FAST_RE.search(line)
            if sm:
                sev = _SEV_MAP.get(sm.group(1).upper(), "INFO")

        threat = threat_p(line)
        if port and port in _HIGH_RISK_PORTS and not threat:
            threat = f"High-Risk Port ({_HIGH_RISK_PORTS[port]})"

        append({
            "timestamp": ts, "src_ip": src_ip, "dst_ip": dst_ip,
            "port": port, "protocol": protocol, "action": action,
            "status": status, "method": method, "path": path,
            "level": level, "message": msg,
            "severity": sev, "threat": threat, "raw": line,
        })

    return records


# ── Helpers ───────────────────────────────────────────────────────────────────
def _fallback_record(line: str) -> Dict:
    rec = {"raw": line, "threat": _detect_threat(line)}
    for ts_pat in _TS_PATTERNS:
        m = ts_pat.search(line)
        if m:
            rec["timestamp"] = _normalise_timestamp(m.group(1))
            break
    rec.setdefault("timestamp", "")
    for k in ("src_ip","dst_ip","port","protocol","action","status","method","path","message","level"):
        rec.setdefault(k, "")
    rec["severity"] = _infer_severity(rec, line)
    return rec


def _normalise_timestamp(ts: str) -> str:
    """Try to normalise any timestamp string to YYYY-MM-DD HH:MM:SS."""
    ts = ts.strip()
    if not ts:
        return ""
    # Already ISO
    if re.match(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", ts):
        return ts[:19].replace("T", " ")
    # US format: 2/28/2026 9:01:23 AM
    m = re.match(r"(\d{1,2})/(\d{1,2})/(\d{4})\s+(\d{1,2}):(\d{2}):(\d{2})\s*(AM|PM)?", ts, re.I)
    if m:
        mo, d, y, h, mi, s, ampm = m.groups()
        h = int(h)
        if ampm:
            if ampm.upper() == "PM" and h != 12:
                h += 12
            elif ampm.upper() == "AM" and h == 12:
                h = 0
        return f"{y}-{int(mo):02d}-{int(d):02d} {h:02d}:{mi}:{s}"
    # Syslog: Feb 28 14:00:00
    m = re.match(r"([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})", ts)
    if m:
        MONTHS = {"jan":1,"feb":2,"mar":3,"apr":4,"may":5,"jun":6,
                  "jul":7,"aug":8,"sep":9,"oct":10,"nov":11,"dec":12}
        mo_n = MONTHS.get(m.group(1).lower(), 1)
        yr = datetime.datetime.now().year
        return f"{yr}-{mo_n:02d}-{int(m.group(2)):02d} {m.group(3)}"
    return ts[:30]  # Return as-is (truncated)


def _win_level_to_severity(level: str, keywords: str = "") -> str:
    level_u = level.upper()
    kw_u = keywords.upper()
    if "AUDIT FAILURE" in kw_u:
        return "HIGH"
    if "CRITICAL" in level_u:
        return "CRITICAL"
    if "ERROR" in level_u:
        return "HIGH"
    if "WARNING" in level_u or "WARN" in level_u:
        return "MEDIUM"
    if "AUDIT SUCCESS" in kw_u:
        return "LOW"
    if "INFORMATION" in level_u:
        return "INFO"
    return "INFO"


def _detect_threat(raw: str) -> str:
    """One combined regex call instead of 12 separate searches."""
    m = _THREAT_RE.search(raw)
    if not m:
        return ""
    # Find which named group matched
    for grp, label in _THREAT_LABEL.items():
        if m.group(grp):
            return label
    return ""


def _infer_severity(rec: Dict, raw: str) -> str:
    raw_up = raw.upper()

    action = rec.get("action", "").upper()
    if action in ("DROP", "REJECT", "BLOCK", "DENY"):
        return "HIGH"
    if action in ("ACCEPT", "ALLOW"):
        return "LOW"

    status = rec.get("status", "")
    if status:
        if status in ("401", "403", "407"):
            return "HIGH"
        first = status[0] if status else ""
        sev = _STATUS_SEVERITY.get(first)
        if sev:
            return sev

    level = rec.get("level", "").upper()
    if level in ("CRITICAL", "FATAL", "EMERGENCY"):
        return "CRITICAL"
    if "ERROR" in level:
        return "HIGH"
    if "WARN" in level:
        return "MEDIUM"

    for sev, keywords in _SEVERITY_KEYWORDS.items():
        for kw in keywords:
            if kw.upper() in raw_up:
                return sev

    return "INFO"


# ─────────────────────────────────────────────────────────────────────────────
def calculate_risk_score(records: List[Dict]) -> Dict:
    """
    Calculate an aggregate risk score from parsed records.
    Returns: {score, label, counts, threats}
    """
    counts  = Counter(r.get("severity", "INFO") for r in records)
    threats = Counter(r.get("threat", "") for r in records if r.get("threat"))
    total   = max(len(records), 1)

    weights = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 0.5, "INFO": 0}
    raw_score = sum(weights.get(sev, 0) * cnt for sev, cnt in counts.items())
    score = min(int(raw_score / total * 10), 100)

    if score >= 70:   label = "CRITICAL"
    elif score >= 40: label = "HIGH"
    elif score >= 20: label = "MEDIUM"
    elif score >= 5:  label = "LOW"
    else:             label = "CLEAN"

    return {"score": score, "label": label, "counts": dict(counts), "threats": dict(threats)}


def extract_top_ips(records: List[Dict], n: int = 10) -> List[tuple]:
    counts = Counter(r.get("src_ip", "") for r in records if r.get("src_ip"))
    return counts.most_common(n)


def extract_timeline(records: List[Dict], bucket_minutes: int = 60) -> Dict[str, int]:
    buckets: Dict[str, int] = {}
    for rec in records:
        ts = rec.get("timestamp", "")
        if len(ts) >= 13:
            label = ts[:13]   # "YYYY-MM-DD HH"
            buckets[label] = buckets.get(label, 0) + 1
    return dict(sorted(buckets.items()))


# ─────────────────────────────────────────────────────────────────────────────
class LogTailer:
    """
    Real-time log file tailer. Watches a file for new lines and calls
    callback(new_lines) whenever new content is appended.
    """
    def __init__(
        self,
        filepath: str,
        callback: Callable[[str], None],
        poll_interval: float = 1.0,
        log_type: str = "generic",
        on_record: Optional[Callable[[Dict], None]] = None,
    ):
        self.filepath      = filepath
        self.callback      = callback
        self.on_record     = on_record
        self.poll_interval = poll_interval
        self.log_type      = log_type
        self._stop_event   = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._last_pos     = 0

    def start(self):
        self._stop_event.clear()
        try:
            self._last_pos = os.path.getsize(self.filepath)
        except OSError:
            self._last_pos = 0
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=3)
            self._thread = None

    def _run(self):
        while not self._stop_event.is_set():
            try:
                current_size = os.path.getsize(self.filepath)
                if current_size > self._last_pos:
                    with open(self.filepath, "r", encoding="utf-8", errors="replace") as f:
                        f.seek(self._last_pos)
                        new_text = f.read()
                    self._last_pos = current_size
                    if new_text.strip():
                        self.callback(new_text)
                        if self.on_record:
                            for rec in parse_log_text(new_text, self.log_type):
                                self.on_record(rec)
                elif current_size < self._last_pos:
                    self._last_pos = 0
                    self.callback("[LOG ROTATED — restarting]\n")
            except OSError:
                pass
            self._stop_event.wait(self.poll_interval)
