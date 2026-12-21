import random
import pandas as pd
from mutate import TECHNIQUES, mutate_field, canon

rng = random.Random(42)
keys = ["method", "path", "query", "body"]
test = pd.read_csv("data/processed/test.csv", dtype=str).fillna("")
lab = pd.read_csv("data/processed/attacks_labeled.csv", dtype=str).fillna("")

att = test[test["label"].astype(int) == 1].merge(lab[keys + ["attack_type"]], on=keys, how="left")
att = att[att["attack_type"].isin(["sqli", "xss"])].reset_index(drop=True)
print("test injection attacks:", att["attack_type"].value_counts().to_dict())

rows, skipped = [], 0
noop = {t: 0 for t in TECHNIQUES}
for i, r in att.iterrows():
    kind = r["attack_type"]
    plain = None
    for tech, kinds in TECHNIQUES.items():
        if kind not in kinds:
            continue
        q, cq = mutate_field(r["query"], tech, kind, rng)
        b, cb = mutate_field(r["body"], tech, kind, rng)
        changed = cq + cb
        if not changed:                 # no single value matched the attack pattern
            skipped += 1
            break
        payload = f"{r['method']} {r['path']} {q} {b}"
        if tech == "plain":
            plain = payload
        elif payload == plain:          # mutation changed nothing (e.g. no spaces)
            noop[tech] += 1
            continue
        rows.append({
            "req_id": i, "technique": tech, "attack_type": kind,
            "original": r["payload"], "mutated": payload,
            "attack_value": " | ".join(n for _, n in changed),
            "valid": all(canon(n) == canon(d) for d, n in changed),
        })

ev = pd.DataFrame(rows)
ev.to_csv("data/processed/evasion_test.csv", index=False)
print("requests skipped (no value matched):", skipped)
print("no-op mutations dropped:", noop)
print("\n", pd.crosstab(ev["technique"], ev["attack_type"]))
print("\nvalid rate:\n", ev.groupby("technique")["valid"].mean().round(4))
for t in TECHNIQUES:
    sub = ev[ev["technique"] == t]["attack_value"]
    print(f"\n--- {t} ---")
    for s in sub.sample(min(3, len(sub)), random_state=1):
        print("  ", s[:150])