import random
import joblib
import pandas as pd
from mutate import full_decode, mutate_value

MODELS = ["logreg_tfidf", "rf_tfidf", "xgb_features"]
ORDER = ["plain", "case", "urlenc", "dblenc", "sqlcomment", "whitespace"]
rng = random.Random(42)

test = pd.read_csv("data/processed/test.csv", dtype=str).fillna("")
norm = test[test["label"].astype(int) == 0].reset_index(drop=True)
print("normal test requests:", len(norm))

def rewrite(raw, tech):
    if not raw:
        return raw
    out = []
    for piece in raw.split("&"):
        if "=" in piece:
            k, v = piece.split("=", 1)
            out.append(k + "=" + mutate_value(full_decode(v), tech, "sqli", rng))
        else:
            out.append(piece)
    return "&".join(out)

variants = {"original": norm["payload"]}
for tech in ORDER:
    variants[tech] = pd.Series(
        [f"{r.method} {r.path} {rewrite(r.query, tech)} {rewrite(r.body, tech)}"
         for r in norm.itertuples()])

rows = []
for name in MODELS:
    m = joblib.load(f"results/{name}.joblib")
    for v, payloads in variants.items():
        fpr = (m.predict_proba(payloads)[:, 1] >= 0.5).mean()
        rows.append({"model": name, "normal_traffic_form": v, "fpr": fpr})

res = pd.DataFrame(rows)
res.to_csv("results/fpr_control.csv", index=False)
print("\nFalse positive rate (%) on NORMAL requests")
print((res.pivot(index="model", columns="normal_traffic_form", values="fpr")
       [["original"] + ORDER] * 100).round(1).to_string())