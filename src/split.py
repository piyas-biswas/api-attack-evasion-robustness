import pandas as pd
from sklearn.model_selection import train_test_split

df = pd.read_csv("data/processed/csic_clean.csv").fillna("")
train, test = train_test_split(df, test_size=0.3, stratify=df.label, random_state=42)
train.to_csv("data/processed/train.csv", index=False)
test.to_csv("data/processed/test.csv", index=False)
print("train:", len(train), "test:", len(test))
print("train attack ratio:", round(train.label.mean(), 3))
print("test attack ratio:", round(test.label.mean(), 3))