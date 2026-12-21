import re
import joblib
import numpy as np, pandas as pd
from mutate import PATTERNS, full_decode, wire_plain, canon

NAMES = ["logreg_tfidf", "logreg_norm", "logreg_adv", "logreg_normadv",
         "rf_tfidf", "rf_norm", "rf_adv", "rf_normadv",
         "xgb_features", "xgb_norm", "xgb_adv", "xgb_normadv"]
KW = re.compile(r"\b(union|select|from|where|insert|drop|delete|update|waitfor|delay|and|or)\b", re.I)

def uniencode(v):
    return "".join(c if (c.isascii() and c.isalnum()) else "%u{:04x}".format(ord(c)) for c in v)

def versioned(v):
    return wire_plain(KW.sub(lambda m: "/*!50000" + m.group(0) + "*/", v))

TECH = {"uniencode": (uniencode, ("sqli", "xss")), "versioned": (versioned, ("sqli",))}

def undo(s):
    s = re.sub(r"%u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
    s = re.sub(r"/\*!\d*(.*?)\*/", r"\1", s, flags=re.S)
    return canon(s)

def rewrite_field(raw, kind, fn):
    if not raw:
        return raw, []
    pieces, changed = [], []
    for piece in raw.split("&"):
        if "=" in piece:
            key, val = piece.split("=", 1)
            dv = full_decode(val)
            if PATTERNS[kind].search(dv):
                new = fn(dv)
                pieces.append(key + "=" + new)
                changed.append((dv, new))
                continue
        pieces.append(piece)
    return "&".join(pieces), changed

keys = ["method", "path", "query", "body"]
test = pd.read_csv("data/processed/test.csv", dtype=str).fillna("")
lab = pd.read_csv("data/processed/attacks_labeled.csv", dtype=str).fillna("")
att = test[test["label"].astype(int) == 1].merge(lab[keys + ["attack_type"]], on=keys, how="left")
att = att[att["attack_type"].isin(["sqli", "xss"])].reset_index(drop=True)

rows = []
for i, r in att.iterrows():
    kind = r["attack_type"]
    for tech, (fn, kinds) in TECH.items():
        if kind not in kinds:
            continue
        q, cq = rewrite_field(r["query"], kind, fn)
        b, cb = rewrite_field(r["body"], kind, fn)
        changed = cq + cb
        if not changed:
            continue
        pq, _ = rewrite_field(r["query"], kind, wire_plain)
        pb, _ = rewrite_field(r["body"], kind, wire_plain)
        payload = f"{r['method']} {r['path']} {q} {b}"
        plain = f"{r['method']} {r['path']} {pq} {pb}"
        if payload == plain:
            continue
        rows.append({"req_id": i, "technique": tech, "original": r["payload"],
                     "mutated": payload, "plain_form": plain,
                     "attack_value": " | ".join(n for _, n in changed),
                     "valid": all(undo(n) == canon(d) for d, n in changed)})

ev = pd.DataFrame(rows)
print(pd.crosstab(ev["technique"], ev["valid"]))
for t in TECH:
    print(f"\n--- {t} samples ---")
    for s in ev[ev["technique"] == t]["attack_value"].sample(3, random_state=1):
        print("  ", s[:140])

out = []
uo = ev.drop_duplicates("req_id")
for name in NAMES:
    m = joblib.load(f"results/{name}.joblib")
    detected = set(uo.loc[m.predict_proba(uo["original"])[:, 1] >= 0.5, "req_id"])
    sub = ev[ev["req_id"].isin(detected)].copy()
    sub["missed"] = m.predict_proba(sub["mutated"])[:, 1] < 0.5
    sub["plain_missed"] = m.predict_proba(sub["plain_form"])[:, 1] < 0.5
    for tech, g in sub.groupby("technique"):
        out.append({"model": name, "technique": tech, "n": len(g),
                    "esr_pct": round(g["missed"].mean() * 100, 1),
                    "plain_pct_same_subset": round(g["plain_missed"].mean() * 100, 1)})
res = pd.DataFrame(out)
res.to_csv("results/extra_esr.csv", index=False)
print("\nESR (%) on techniques the normalizer does not undo")
print(res.to_string(index=False))

def rewrite_all(raw, fn):
    if not raw:
        return raw
    parts = []
    for piece in raw.split("&"):
        if "=" in piece:
            k, v = piece.split("=", 1)
            parts.append(k + "=" + fn(full_decode(v)))
        else:
            parts.append(piece)
    return "&".join(parts)

normal = test[test["label"].astype(int) == 0]
orig_n = normal["payload"].tolist()
uni_n = [f"{r.method} {r.path} {rewrite_all(r.query, uniencode)} {rewrite_all(r.body, uniencode)}"
         for r in normal.itertuples()]
print("\nFALSE POSITIVE RATE (%) on normal traffic")
for name in NAMES:
    m = joblib.load(f"results/{name}.joblib")
    a = (m.predict_proba(orig_n)[:, 1] >= 0.5).mean() * 100
    b = (m.predict_proba(uni_n)[:, 1] >= 0.5).mean() * 100
    print(f"  {name:14} original {a:5.1f}   uniencode {b:5.1f}")