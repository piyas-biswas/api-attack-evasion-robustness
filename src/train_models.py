import os, time
import pandas as pd, joblib
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (precision_score, recall_score, f1_score,
                             roc_auc_score, average_precision_score, confusion_matrix)
from xgboost import XGBClassifier
from features import featurize

os.makedirs("results", exist_ok=True)
train = pd.read_csv("data/processed/train.csv").fillna("")
test = pd.read_csv("data/processed/test.csv").fillna("")

def tfidf():
    return TfidfVectorizer(analyzer="char", ngram_range=(2, 4),
                           max_features=50000, lowercase=False)

models = {
    "logreg_tfidf": Pipeline([("tfidf", tfidf()),
                              ("clf", LogisticRegression(max_iter=1000))]),
    "rf_tfidf": Pipeline([("tfidf", tfidf()),
                          ("clf", RandomForestClassifier(n_estimators=100, n_jobs=-1,
                                                         random_state=42))]),
    "xgb_features": Pipeline([("feat", FunctionTransformer(featurize)),
                              ("clf", XGBClassifier(n_estimators=300, max_depth=6,
                                                    learning_rate=0.1, random_state=42,
                                                    eval_metric="logloss"))]),
}

rows = []
for name, m in models.items():
    print("training", name, "...")
    t0 = time.time()
    m.fit(train.payload, train.label)
    train_s = time.time() - t0

    t0 = time.time()
    proba = m.predict_proba(test.payload)[:, 1]
    ms_per_req = (time.time() - t0) / len(test) * 1000
    pred = (proba >= 0.5).astype(int)

    tn, fp, fn, tp = confusion_matrix(test.label, pred).ravel()
    rows.append({
        "model": name,
        "precision": precision_score(test.label, pred),
        "recall": recall_score(test.label, pred),
        "f1": f1_score(test.label, pred),
        "roc_auc": roc_auc_score(test.label, proba),
        "pr_auc": average_precision_score(test.label, proba),
        "fpr": fp / (fp + tn),
        "train_seconds": round(train_s, 1),
        "ms_per_request": round(ms_per_req, 3),
    })
    joblib.dump(m, f"results/{name}.joblib")

res = pd.DataFrame(rows).round(4)
res.to_csv("results/baseline.csv", index=False)
print(res.to_string(index=False))