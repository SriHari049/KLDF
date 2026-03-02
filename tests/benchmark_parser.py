"""
KLDF - Log Parser Performance Benchmark
"""
import sys, time, random, datetime
sys.path.insert(0, r'C:\Users\Sm!le\OneDrive\Desktop\KLDF')
from core.log_parser import parse_log_text, calculate_risk_score

def make_firewall_log(n):
    IPS  = [f"192.168.{a}.{b}" for a in range(6) for b in range(1, 30)]
    EXT  = ["1.2.3.4","5.5.5.5","8.8.8.8","185.220.101.34","104.21.0.1","45.33.32.156"]
    PORTS= [22,80,443,3389,8080,3306,21,25,53,445,1433]
    rc   = random.choice
    base = datetime.datetime(2026, 1, 1)
    atk  = ["SELECT * FROM users;--","../etc/passwd","cmd.exe /c whoami",""]
    lines = []
    for i in range(n):
        ts  = (base + datetime.timedelta(seconds=i//2)).strftime("%Y-%m-%d %H:%M:%S")
        src = rc(EXT if i%3==0 else IPS)
        dst = rc(IPS)
        p   = rc(PORTS)
        pr  = rc(["TCP","UDP","ICMP"])
        act = rc(["ACCEPT"]*6 + ["DROP"]*3 + ["REJECT"])
        ex  = (" "+rc(atk)) if i%20==0 else ""
        lines.append(f"{ts} SRC={src} DST={dst} DPT={p} PROTO={pr} {act}{ex}")
    return "\n".join(lines)

def make_generic_log(n):
    LV = ["INFO"]*6+["WARNING"]*2+["ERROR"]+["CRITICAL"]
    MS = [
        "User login from 192.168.1.1","Failed auth from 5.5.5.5 brute force",
        "Disk 95pct", "SELECT * FROM users; DROP TABLE sessions;--",
        "cmd.exe /c powershell","Service started","Connection refused port 443",
    ]
    rc = random.choice; base = datetime.datetime(2026, 1, 1)
    return "\n".join(
        f"{(base+datetime.timedelta(seconds=i)).strftime('%Y-%m-%d %H:%M:%S')} {rc(LV)} {rc(MS)}"
        for i in range(n)
    )

SIZES = [100_000, 500_000]
print("=" * 62)
print("  KLDF Log Parser - Performance Benchmark")
print("=" * 62)

for gen, lt, label in [
    (make_firewall_log, "firewall", "Firewall"),
    (make_generic_log,  "generic",  "Generic "),
]:
    for n in SIZES:
        raw = gen(n)
        mb  = len(raw.encode()) / 1e6
        t1  = time.monotonic()
        recs= parse_log_text(raw, lt)
        dur = time.monotonic() - t1
        risk= calculate_risk_score(recs)
        thr = sum(1 for r in recs if r.get("threat"))
        spd = int(len(recs)/dur)
        print(f"  {label} {n:>7,} lines | {mb:5.1f} MB | "
              f"{dur:5.2f}s | {spd:>8,}/sec | "
              f"risk={risk['label']:<8} | threats={thr:,}")

print("=" * 62)
