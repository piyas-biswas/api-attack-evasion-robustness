import random
import pandas as pd, joblib
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from features import featurize
from normalize import normalize_all
from mutate import full_decode, mutate_value

TRAIN_TECH = ["case", "urlenc", "sqlcomment"]   # held out: dblenc, whitespace, uniencode, versioned
rng = random.Random(42)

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

train = pd.read_csv("data/processed/train.csv", dtype=str).fillna("")
train["label"] = train["label"].astype(int)

aug = train.copy()
techs = [rng.choice(TRAIN_TECH) for _ in range(len(aug))]
aug["payload"] = [f"{r.method} {r.path} {rewrite(r.query, t)} {rewrite(r.body, t)}"
                  for r, t in zip(aug.itertuples(), techs)]
both = pd.concat([train, aug], ignore_index=True)
print("training rows:", len(train), "->", len(both))

def tfidf():
    return TfidfVectorizer(analyzer="char", ngram_range=(2, 4),
                           max_features=50000, lowercase=False)

def build(norm):
    pre = [("norm", FunctionTransformer(normalize_all))] if norm else []
    return {
        "logreg": Pipeline(pre + [("tfidf", tfidf()), ("clf", LogisticRegression(max_iter=1000))]),
        "rf": Pipeline(pre + [("tfidf", tfidf()),
                              ("clf", RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=42))]),
        "xgb": Pipeline(pre + [("feat", FunctionTransformer(featurize)),
                               ("clf", XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1,
                                                     random_state=42, eval_metric="logloss"))]),
    }

for suffix, norm in [("adv", False), ("normadv", True)]:
    for base, m in build(norm).items():
        name = f"{base}_{suffix}"
        print("training", name, "...")
        m.fit(both["payload"], both["label"])
        joblib.dump(m, f"results/{name}.joblib")