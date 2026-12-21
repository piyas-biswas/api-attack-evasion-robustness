import pandas as pd

tr = pd.read_csv("data/processed/train.csv").fillna("")
print("share of requests containing each pattern (train set)\n")
print(f"{'pattern':8} {'normal':>8} {'attack':>8}")
for pat in ["%25", "%27", "%3C", "%20", "+", "%F1", "%2F", "%40"]:
    s = tr.groupby("label")["payload"].apply(
        lambda x: x.str.contains(pat, regex=False).mean())
    print(f"{pat:8} {s[0]:8.3f} {s[1]:8.3f}")