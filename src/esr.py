import os, math
import joblib
import numpy as np
import pandas as pd

MODELS = ["logreg_tfidf", "rf_tfidf", "xgb_features"]
ORDER = ["plain", "case", "urlenc", "dblenc", "sqlcomment", "whitespace"]

def wilson(k, n, z=1.96):
    if n == 0:
        return np.nan, np.nan
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - m) / d, (c + m) / d

ev = pd.read_csv("data/processed/evasion_test.csv").fillna("")
orig = ev.drop_duplicates("req_id")[["req_id", "original"]]

rows = []
for name in MODELS:
    path = f"results/{name}.joblib"
    if not os.path.exists(path):
        print("missing", path, "- run python src\\train_models.py first")
        continue
    m = joblib.load(path)
    p0 = m.predict_proba(orig["original"])[:, 1] >= 0.5
    detected = set(orig.loc[p0, "req_id"])
    print(f"{name}: detects {p0.mean():.1%} of {len(orig)} injection attacks before mutation")

    sub_all = ev[ev["req_id"].isin(detected)].copy()
    sub_all["missed"] = m.predict_proba(sub_all["mutated"])[:, 1] < 0.5
    for tech in ORDER:
        s = sub_all[sub_all["technique"] == tech]
        n, k = len(s), int(s["missed"].sum())
        lo, hi = wilson(k, n)
        rows.append({"model": name, "technique": tech, "n": n, "evaded": k,
                     "esr": k / n if n else np.nan, "ci_low": lo, "ci_high": hi})

res = pd.DataFrame(rows)
res.to_csv("results/esr.csv", index=False)
print("\nESR (%), rows = models, columns = techniques")
print((res.pivot(index="model", columns="technique", values="esr")[ORDER] * 100).round(1).to_string())
print()
print(res.round(3).to_string(index=False))