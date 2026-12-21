import random
import joblib
import numpy as np, pandas as pd
from urllib.parse import quote, quote_plus
from sklearn.metrics import precision_score, recall_score, f1_score
from mutate import full_decode, mutate_value

NAMES = ["logreg_tfidf", "logreg_norm", "logreg_adv", "logreg_normadv",
         "rf_tfidf", "rf_norm", "rf_adv", "rf_normadv",
         "xgb_features", "xgb_norm", "xgb_adv", "xgb_normadv"]
ORDER = ["plain", "case", "urlenc", "dblenc", "sqlcomment", "whitespace"]
rng = random.Random(42)

test = pd.read_csv("data/processed/test.csv", dtype=str).fillna("")
y = test["label"].astype(int)
norm_rows = test[y == 0].reset_index(drop=True)
ev = pd.read_csv("data/processed/evasion_test.csv").fillna("")
orig = ev.drop_duplicates("req_id")[["req_id", "original"]]

def ctrl_value(v, tech):
    # spaces become "+" for url encoding, as in CSIC's own traffic
    if tech == "urlenc":
        return quote_plus(v, safe="", encoding="latin-1")
    if tech == "dblenc":   # always contains %25, so this row measures the %25 shortcut
        return quote(quote_plus(v, safe="", encoding="latin-1"), safe="")
    return mutate_value(v, tech, "sqli", rng)

def rewrite(raw, tech):
    if not raw:
        return raw
    out = []
    for piece in raw.split("&"):
        if "=" in piece:
            k, v = piece.split("=", 1)
            out.append(k + "=" + ctrl_value(full_decode(v), tech))
        else:
            out.append(piece)
    return "&".join(out)

variants = {"original": norm_rows["payload"]}
for tech in ORDER:
    variants[tech] = pd.Series(
        [f"{r.method} {r.path} {rewrite(r.query, tech)} {rewrite(r.body, tech)}"
         for r in norm_rows.itertuples()])

clean, esr_rows, fpr_rows = [], [], []
for name in NAMES:
    m = joblib.load(f"results/{name}.joblib")
    pred = (m.predict_proba(test["payload"])[:, 1] >= 0.5).astype(int)
    clean.append({"model": name,
                  "precision": precision_score(y, pred),
                  "recall": recall_score(y, pred),
                  "f1": f1_score(y, pred),
                  "fpr": ((pred == 1) & (y == 0)).sum() / (y == 0).sum()})

    hit = m.predict_proba(orig["original"])[:, 1] >= 0.5
    detected = set(orig.loc[hit, "req_id"])
    sub = ev[ev["req_id"].isin(detected)].copy()
    sub["missed"] = m.predict_proba(sub["mutated"])[:, 1] < 0.5
    for tech in ORDER:
        s = sub[sub["technique"] == tech]
        esr_rows.append({"model": name, "technique": tech, "n": len(s),
                         "esr": s["missed"].mean() if len(s) else np.nan})
    for v, payloads in variants.items():
        fpr_rows.append({"model": name, "form": v,
                         "fpr": (m.predict_proba(payloads)[:, 1] >= 0.5).mean()})

clean = pd.DataFrame(clean).round(4)
esr = pd.DataFrame(esr_rows)
fpr = pd.DataFrame(fpr_rows)
clean.to_csv("results/defense_clean.csv", index=False)
esr.to_csv("results/defense_esr.csv", index=False)
fpr.to_csv("results/defense_fpr_control.csv", index=False)

print("CLEAN TEST METRICS (attack class)")
print(clean.to_string(index=False))
print("\nESR (%) on injection attacks")
print((esr.pivot(index="model", columns="technique", values="esr")[ORDER] * 100)
      .round(1).loc[NAMES].to_string())
print("\nFALSE POSITIVE RATE (%) ON RE-WRITTEN NORMAL TRAFFIC")
print((fpr.pivot(index="model", columns="form", values="fpr")[["original"] + ORDER] * 100)
      .round(1).loc[NAMES].to_string())