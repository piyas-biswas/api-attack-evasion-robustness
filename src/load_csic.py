import pandas as pd
from urllib.parse import urlsplit

df = pd.read_csv("data/raw/csic_database.csv").fillna("")

# keep only request parts, drop headers (a known shortcut in this dataset)
df["url_clean"] = df["URL"].astype(str).str.replace(r"\s+HTTP/\d\.\d$", "", regex=True)
parts = df["url_clean"].apply(urlsplit)

out = pd.DataFrame({
    "method": df["Method"],
    "path": parts.apply(lambda u: u.path),
    "query": parts.apply(lambda u: u.query),
    "body": df["content"].astype(str),
    "label": df["classification"].astype(int),
})
out = out.drop_duplicates()
out["payload"] = out.method + " " + out.path + " " + out["query"] + " " + out.body
out.to_csv("data/processed/csic_clean.csv", index=False)
print(out.label.value_counts())