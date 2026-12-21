import pandas as pd
pd.set_option("display.max_colwidth", 80)
df = pd.read_csv("data/processed/csic_clean.csv").fillna("")

print("ATTACK samples")
print(df[df.label == 1].sample(8, random_state=1)[["method", "path", "query", "body"]].to_string())
print("\nNORMAL POST samples")
print(df[(df.label == 0) & (df.method == "POST")].head(5)[["path", "body"]].to_string())
print("\nMethods:\n", df.method.value_counts())