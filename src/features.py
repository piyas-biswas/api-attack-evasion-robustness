import math
import pandas as pd
from collections import Counter

SQL = ["select", "union", "insert", "drop", "update", "delete", "or", "and", "sleep", "exec"]
JS = ["script", "alert", "onerror", "onload", "javascript", "iframe", "document", "cookie"]
SPECIAL = "'\"<>;()-=&/\\*#"

def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())

def features(p):
    low = p.lower()
    n = max(len(p), 1)
    f = {
        "len": len(p),
        "entropy": entropy(p),
        "pct": p.count("%"),
        "digit_ratio": sum(ch.isdigit() for ch in p) / n,
        "upper_ratio": sum(ch.isupper() for ch in p) / n,
        "n_params": p.count("&") + 1,
    }
    for ch in SPECIAL:
        f[f"c_{ord(ch)}"] = p.count(ch)      # ord() keeps column names safe for XGBoost
    for k in SQL:
        f[f"sql_{k}"] = low.count(k)
    for k in JS:
        f[f"js_{k}"] = low.count(k)
    return f

def featurize(texts):
    return pd.DataFrame([features(t) for t in texts])