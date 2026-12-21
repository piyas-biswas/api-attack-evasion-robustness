import pandas as pd, joblib
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, roc_auc_score, average_precision_score

train = pd.read_csv("data/processed/train.csv").fillna("")
test = pd.read_csv("data/processed/test.csv").fillna("")

model = Pipeline([
    ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(2, 4),
                              max_features=50000, lowercase=False)),
    ("clf", LogisticRegression(max_iter=1000))])
model.fit(train.payload, train.label)

pred = model.predict(test.payload)
proba = model.predict_proba(test.payload)[:, 1]
print(classification_report(test.label, pred, digits=4))
print("ROC-AUC:", round(roc_auc_score(test.label, proba), 4))
print("PR-AUC:", round(average_precision_score(test.label, proba), 4))
joblib.dump(model, "results/logreg_baseline.joblib")