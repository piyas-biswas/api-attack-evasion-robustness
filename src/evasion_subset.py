import re
import pandas as pd
from urllib.parse import unquote_plus

df = pd.read_csv("data/processed/csic_clean.csv").fillna("")
att = df[df.label == 1].copy()

def decode(s):
    for _ in range(5):
        n = unquote_plus(s)
        if n == s:
            break
        s = n
    return s

att["decoded"] = (att["query"] + "&" + att["body"]).apply(decode).str.lower()

SQLI = (r"\bunion\b.{0,20}\bselect\b"
        r"|\bselect\b.{0,60}\bfrom\b"
        r"|\b(?:and|or)\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+"
        r"|['\"]\s*(?:or|and)\b"
        r"|\bwaitfor\b\s+delay\b"
        r"|\bsleep\s*\("
        r"|\b(?:drop|insert|delete|update)\b\s+(?:table|into|from)\b"
        r"|;\s*--|'\s*--")
XSS = (r"<script|javascript:|onerror\s*=|onload\s*=|onmouseover\s*="
       r"|<img|<iframe|<svg|alert\s*\(")

is_sqli = att.decoded.str.contains(SQLI, regex=True, flags=re.S)
is_xss = att.decoded.str.contains(XSS, regex=True, flags=re.S)

att["attack_type"] = "other"
att.loc[is_sqli, "attack_type"] = "sqli"
att.loc[is_xss, "attack_type"] = "xss"

print(att.attack_type.value_counts())
att.drop(columns="decoded").to_csv("data/processed/attacks_labeled.csv", index=False)

def clean(s):
    return re.sub(r"\s+", " ", str(s))

for t, pat in [("sqli", SQLI), ("xss", XSS)]:
    sub = att[att.attack_type == t]
    ctx = sub.decoded.str.extract(r"(?s)(.{0,40}(?:" + pat + r").{0,40})")[0]
    print(f"\n--- {t} ({len(sub)}) ---")
    for s in ctx.sample(min(10, len(sub)), random_state=1):
        print("  ", clean(s))

sub = att[att.attack_type == "other"]
print(f"\n--- other ({len(sub)}) ---")
for s in sub.decoded.sample(8, random_state=1):
    print("  ", clean(s)[:140])