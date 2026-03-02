"""Profile where time is spent per-line in firewall parsing."""
import sys, time, random, datetime, cProfile, pstats, io
sys.path.insert(0, r'C:\Users\Sm!le\OneDrive\Desktop\KLDF')

def make_fw(n=50000):
    IPS=["192.168.1.1","192.168.2.5","10.0.0.1"]
    EXT=["5.5.5.5","8.8.8.8","1.2.3.4"]
    rc=random.choice; base=datetime.datetime(2026,1,1)
    return "\n".join(
        f"{(base+datetime.timedelta(seconds=i)).strftime('%Y-%m-%d %H:%M:%S')} "
        f"SRC={rc(EXT if i%3==0 else IPS)} DST={rc(IPS)} "
        f"DPT={rc([22,80,443,3389])} PROTO={rc(['TCP','UDP'])} "
        f"{rc(['ACCEPT','DROP','REJECT'])}"
        for i in range(n)
    )

raw = make_fw(50000)

from core.log_parser import parse_log_text, _detect_threat, _parse_firewall_fast

pr = cProfile.Profile()
pr.enable()
recs = parse_log_text(raw, "firewall")
pr.disable()

s = io.StringIO()
ps = pstats.Stats(pr, stream=s).sort_stats("cumulative")
ps.print_stats(15)
print(s.getvalue())
print(f"Result: {len(recs):,} records")
