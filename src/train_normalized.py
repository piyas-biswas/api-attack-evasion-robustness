import time
import pandas as pd, joblib
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from features import featurize
from normalize import normalize_all

train = pd.read_csv("data/processed/train.csv").fillna("")

def tfidf():
    return TfidfVectorizer(analyzer="char", ngram_range=(2, 4),
                           max_features=50000, lowercase=False)

models = {
    "logreg_norm": Pipeline([("norm", FunctionTransformer(normalize_all)),
                             ("tfidf", tfidf()),
                             ("clf", LogisticRegression(max_iter=1000))]),
    "rf_norm": Pipeline([("norm", FunctionTransformer(normalize_all)),
                         ("tfidf", tfidf()),
                         ("clf", RandomForestClassifier(n_estimators=100, n_jobs=-1,
                                                        random_state=42))]),
    "xgb_norm": Pipeline([("norm", FunctionTransformer(normalize_all)),
                          ("feat", FunctionTransformer(featurize)),
                          ("clf", XGBClassifier(n_estimators=300, max_depth=6,
                                                learning_rate=0.1, random_state=42,
                                                eval_metric="logloss"))]),
}

for name, m in models.items():
    print("training", name, "...")
    t0 = time.time()
    m.fit(train.payload, train.label)
    print("  done in", round(time.time() - t0, 1), "s")
    joblib.dump(m, f"results/{name}.joblib")