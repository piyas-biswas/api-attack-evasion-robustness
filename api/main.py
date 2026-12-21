import os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))  # models need features/normalize

import joblib
from fastapi import FastAPI
from pydantic import BaseModel

ROOT = os.path.join(os.path.dirname(__file__), "..", "results")
MODELS = {
    "baseline": joblib.load(os.path.join(ROOT, "logreg_tfidf.joblib")),
    "hardened": joblib.load(os.path.join(ROOT, "logreg_normadv.joblib")),
}

app = FastAPI(title="API attack detector")

class Req(BaseModel):
    method: str
    path: str
    query: str = ""
    body: str = ""

@app.get("/health")
def health():
    return {"status": "ok", "variants": list(MODELS)}

@app.post("/predict")
def predict(r: Req, variant: str = "hardened", threshold: float = 0.5):
    model = MODELS.get(variant, MODELS["hardened"])
    payload = f"{r.method} {r.path} {r.query} {r.body}"   # same format as training
    t0 = time.perf_counter()
    score = float(model.predict_proba([payload])[0][1])
    ms = (time.perf_counter() - t0) * 1000
    return {"attack": score >= threshold, "score": round(score, 4),
            "variant": variant, "ms": round(ms, 2)}