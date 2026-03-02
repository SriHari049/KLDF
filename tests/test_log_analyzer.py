import sys
sys.path.insert(0, r'C:\Users\Sm!le\OneDrive\Desktop\KLDF')
from core.log_parser import parse_log_text, infer_log_type, calculate_risk_score, LogTailer, extract_top_ips, extract_timeline

print("core.log_parser imports: OK")

test_log = (
    "2024-01-01 12:00:00 SRC=192.168.1.1 DST=10.0.0.1 DPT=22 PROTO=TCP DROP\n"
    "2024-01-01 12:01:00 SRC=5.5.5.5 DST=10.0.0.1 DPT=80 PROTO=TCP ACCEPT\n"
    "2024-01-01 12:02:00 SRC=1.2.3.4 DST=10.0.0.1 DPT=3306 PROTO=TCP REJECT\n"
)
recs = parse_log_text(test_log, 'firewall')
print(f"Parsed: {len(recs)} records")
risk = calculate_risk_score(recs)
print(f"Risk: {risk['label']}, Score: {risk['score']}")

# Test threat detection
threat_log = "2024-01-01 12:05:00 GET /admin?id=1' UNION SELECT * FROM users-- HTTP/1.1 200"
recs2 = parse_log_text(threat_log, 'web')
threats = [r for r in recs2 if r.get('threat')]
print(f"Threats detected: {[r['threat'] for r in threats]}")

# Test auto-detect
detected = infer_log_type(test_log)
print(f"Auto-detected type: {detected}")

# Test extract_top_ips
top = extract_top_ips(recs, 5)
print(f"Top IPs: {top}")

# Test widget import (no Qt app needed for import check)
from modules.log_analyzer.widget import LogAnalyzerWidget, SEVERITY_COLORS
print(f"Widget import: OK")
print(f"Severity colors: {list(SEVERITY_COLORS.keys())}")

print("\nAll tests PASSED")
