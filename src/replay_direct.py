import csv, os, re, sys, time, random, json, http.client
from datetime import datetime, timezone
import pandas as pd

N = int(sys.argv[1]) if len(sys.argv) > 1 else 100     # requests per group
HOST, PORT = "127.0.0.1", 8001
VARIANTS = ["baseline", "hardened"]
LOG = "results/decisions.csv"
HEADER = ["ts", "method", "path", "excerpt", "variant", "score", "blocked", "status", "model_ms", "total_ms"]
SENSITIVE = re.compile(r"(?i)\b(password\w*|pwd|ntc|dni|email|login)=([^&]*)")

test = pd.read_csv("data/processed/test.csv", dtype=str).fillna("")
ev = pd.read_csv("data/processed/evasion_test.csv").fillna("")

jobs = []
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

def excerpt(query, body):
    s = (query + " " + body).strip()
    return SENSITIVE.sub(lambda m: m.group(1) + "=***", s)[:300]

os.makedirs("results", exist_ok=True)
new_file = not os.path.exists(LOG) or os.path.getsize(LOG) == 0
logf = open(LOG, "a", newline="", encoding="utf-8")
writer = csv.writer(logf, quoting=csv.QUOTE_NONNUMERIC)
if new_file:
    writer.writerow(HEADER)
    logf.flush()

rows = []
for variant in VARIANTS:
    print(f"scoring {len(jobs)} requests with variant={variant} ...")
    conn = http.client.HTTPConnection(HOST, PORT, timeout=5)
    for group, payload in jobs:
        parts = payload.split(" ", 3)
        if len(parts) != 4:
            continue
        method, path, query, body = parts
        data = json.dumps({"method": method, "path": path, "query": query, "body": body})
        t0 = time.perf_counter()
        try:
            conn.request("POST", f"/predict?variant={variant}", body=data,
                         headers={"Content-Type": "application/json"})
            r = json.loads(conn.getresponse().read())
            score, model_ms, status = r["score"], r["ms"], "ok"
        except Exception:
            score, model_ms, status = 0.0, 0.0, "model_unavailable"
            conn.close()
            conn = http.client.HTTPConnection(HOST, PORT, timeout=5)
        total_ms = (time.perf_counter() - t0) * 1000
        blocked = int(score >= 0.5)
        writer.writerow([datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), method,
                         path[:500], excerpt(query, body), variant, round(score, 4), blocked,
                         status, round(model_ms, 2), round(total_ms, 2)])
        rows.append({"variant": variant, "group": group, "method": method,
                     "blocked": blocked, "ms": total_ms, "status": status})
        if len(rows) % 20 == 0:
            logf.flush()
logf.close()

df = pd.DataFrame(rows)
df.to_csv("results/replay_direct.csv", index=False)
print("\nBLOCKED (%) by group")
print((df.pivot_table(index="group", columns="variant", values="blocked", aggfunc="mean") * 100)
      .round(1).to_string())
print("\nMEAN / P95 LATENCY (ms), request to model service")
print(df.groupby("variant")["ms"].agg(mean=lambda s: round(s.mean(), 1),
                                      p95=lambda s: round(s.quantile(0.95), 1)).to_string())
print("\nNORMAL requests blocked (%) by method")
print((df[df["group"] == "normal"].pivot_table(index="method", columns="variant",
      values="blocked", aggfunc="mean") * 100).round(1).to_string())
print("\nrequests with an unavailable model:", int((df["status"] != "ok").sum()))