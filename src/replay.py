import sys, time, random, http.client
import pandas as pd

LABEL = sys.argv[1] if len(sys.argv) > 1 else "run"   # name for the output file
N = int(sys.argv[2]) if len(sys.argv) > 2 else 100    # requests per group
HOST, PORT = "localhost", 5000

test = pd.read_csv("data/processed/test.csv", dtype=str).fillna("")
ev = pd.read_csv("data/processed/evasion_test.csv").fillna("")

jobs = []                                              # (group, payload)
normal = test[test["label"] == "0"]
for p in normal["payload"].sample(min(N, len(normal)), random_state=42):
    jobs.append(("normal", p))
orig = ev.drop_duplicates("req_id")
for p in orig["original"].sample(min(N, len(orig)), random_state=42):
    jobs.append(("attack_original", p))
for tech, g in ev.groupby("technique"):
    for p in g["mutated"].sample(min(N, len(g)), random_state=42):
        jobs.append((f"attack_{tech}", p))
random.Random(42).shuffle(jobs)
print(f"sending {len(jobs)} requests to http://{HOST}:{PORT} ({LABEL})")

def send(conn, method, path, query, body):
    target = path + ("?" + query if query else "")
    headers, data = {}, None
    if body:
        data = body.encode("latin-1", errors="replace")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    conn.request(method, target, body=data, headers=headers)
    resp = conn.getresponse()
    resp.read()
    return resp.status

rows = []
conn = http.client.HTTPConnection(HOST, PORT, timeout=5)
for group, payload in jobs:
    parts = payload.split(" ", 3)                      # METHOD path query body
    if len(parts) != 4:
        rows.append({"group": group, "method": "?", "status": -2, "ms": 0})
        continue
    method, path, query, body = parts
    t0 = time.perf_counter()
    try:
        status = send(conn, method, path, query, body)
    except Exception:
        status = -1                                    # request could not be sent
        conn.close()
        conn = http.client.HTTPConnection(HOST, PORT, timeout=5)
    rows.append({"group": group, "method": method, "status": status,
                 "ms": (time.perf_counter() - t0) * 1000})

df = pd.DataFrame(rows)
df["blocked"] = df["status"] == 403
df["allowed"] = df["status"] == 200
df.to_csv(f"results/replay_{LABEL}.csv", index=False)

summary = df.groupby("group").agg(
    n=("status", "size"),
    blocked_pct=("blocked", lambda s: round(s.mean() * 100, 1)),
    allowed_pct=("allowed", lambda s: round(s.mean() * 100, 1)),
    other=("status", lambda s: int((~s.isin([200, 403])).sum())),
    mean_ms=("ms", lambda s: round(s.mean(), 1)),
    p95_ms=("ms", lambda s: round(s.quantile(0.95), 1)),
)
print(summary.to_string())

nm = df[df["group"] == "normal"]
print("\nnormal requests blocked (%) by method:")
print((nm.groupby("method")["blocked"].mean() * 100).round(1).to_string())