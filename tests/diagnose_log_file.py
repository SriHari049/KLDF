"""
KLDF - Log File Diagnostic Tool
Checks your uploaded log file and shows exactly what the parser sees.
"""
import sys, os
sys.path.insert(0, r'C:\Users\Sm!le\OneDrive\Desktop\KLDF')
from core.log_parser import parse_log_text, infer_log_type, calculate_risk_score

FILES = [
    r"C:\Users\Sm!le\OneDrive\Desktop\logfile.evtx",
    r"C:\Users\Sm!le\Downloads\kldf_sample_logs (1).txt",
    r"C:\Users\Sm!le\Downloads\kldf_sample_logs.txt",
]

SEP = "=" * 65

for path in FILES:
    if not os.path.exists(path):
        continue

    fname = os.path.basename(path)
    size  = os.path.getsize(path)
    print(f"\n{SEP}")
    print(f"  FILE : {fname}")
    print(f"  SIZE : {size:,} bytes ({size/1024:.1f} KB)")
    print(SEP)

    # --- .evtx is binary Windows Event Log - cannot parse as text ---
    if path.endswith(".evtx"):
        print("  FORMAT : Windows Event Log (.evtx) - BINARY format")
        print("  STATUS : CANNOT be read as plain text!")
        print()
        print("  HOW TO USE IT IN KLDF:")
        print("  1. Press Win+R -> eventvwr.msc")
        print("  2. File -> Open Saved Log -> select logfile.evtx")
        print("  3. Right-click on the log name -> 'Save All Events As...'")
        print("  4. Choose format: Text (Tab-delimited)(*.txt)  <-- IMPORTANT")
        print("  5. Save as 'security_export.txt' on Desktop")
        print("  6. Load 'security_export.txt' into KLDF Log Analyzer")
        # Try reading first few bytes to confirm binary
        with open(path, "rb") as f:
            header = f.read(8)
        print(f"\n  File header (hex): {header.hex().upper()}")
        print(f"  Expected EVTX magic: 456C6646 ('ElfFile') -> ", end="")
        print("CONFIRMED BINARY" if header[:4] == b"ElfF" else "Unknown format")
        continue

    # --- Text file: read and diagnose ---
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except Exception as e:
        print(f"  ERROR reading file: {e}")
        continue

    lines = raw.splitlines()
    non_empty = [l for l in lines if l.strip()]
    print(f"  FORMAT : Text file")
    print(f"  LINES  : {len(lines):,} total  |  {len(non_empty):,} non-empty")
    print()

    # Show first 5 lines
    print("  FIRST 5 LINES:")
    for i, line in enumerate(lines[:5], 1):
        print(f"    [{i}] {line[:120]}")
    print()

    # Auto-detect type
    detected = infer_log_type(raw)
    print(f"  AUTO-DETECTED TYPE: {detected}")

    # Parse
    records = parse_log_text(raw, detected)
    risk    = calculate_risk_score(records)
    threats = [r for r in records if r.get("threat")]
    parsed_rich = sum(1 for r in records
                      if r.get("timestamp") or r.get("level") or r.get("event_id"))

    print(f"  PARSED RECORDS  : {len(records):,}")
    print(f"  STRUCTURED (rich): {parsed_rich:,}  ({parsed_rich/max(len(records),1)*100:.0f}%)")
    print(f"  FALLBACK only   : {len(records)-parsed_rich:,}")
    print(f"  THREATS FOUND   : {len(threats):,}")
    print(f"  RISK LEVEL      : {risk['label']}  (score {risk['score']}/100)")
    print(f"  SEVERITY COUNTS : {risk['counts']}")

    # Sample parsed records
    if records:
        print()
        print("  SAMPLE PARSED RECORDS (first 3):")
        for i, r in enumerate(records[:3], 1):
            print(f"    [{i}] ts={r.get('timestamp','—')!r:22}  "
                  f"src={r.get('src_ip','—')!r:16}  "
                  f"sev={r.get('severity','—')!r:10}  "
                  f"threat={r.get('threat','—')!r}")
            print(f"        raw: {r.get('raw','')[:100]}")

    # Check if nothing parsed correctly
    if parsed_rich == 0:
        print()
        print("  WARNING: 0 records were parsed with structured fields!")
        print("  POSSIBLE CAUSES:")
        print("    - Wrong log type selected (try 'generic' or 'windows_evtx')")
        print("    - Non-standard timestamp format")
        print("    - File encoding issue (try saving as UTF-8)")
        print()
        print("  FIRST LINE RAW BYTES (helps diagnose encoding):")
        with open(path, "rb") as f:
            raw_bytes = f.read(200)
        print(f"    {raw_bytes[:100]}")
        # Detect BOM
        if raw_bytes[:3] == b'\xef\xbb\xbf':
            print("    BOM detected: UTF-8 with BOM (OK)")
        elif raw_bytes[:2] in (b'\xff\xfe', b'\xfe\xff'):
            print("    BOM detected: UTF-16 (may cause issues - save as UTF-8)")
        elif raw_bytes[:4] == b'\xff\xfe\x00\x00':
            print("    BOM detected: UTF-32 (may cause issues - save as UTF-8)")

print(f"\n{SEP}")
print("  DIAGNOSIS COMPLETE")
print(SEP)
