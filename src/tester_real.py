import sys, json, random, urllib.request
sys.path.insert(0, "src")
import pandas as pd
import streamlit as st
from normalize import normalize

st.set_page_config(page_title="Real test requests", layout="wide")
st.title("Check real requests from the test set")

@st.cache_data
def load():
    test = pd.read_csv("data/processed/test.csv", dtype=str).fillna("")
    ev = pd.read_csv("data/processed/evasion_test.csv").fillna("")
    groups = {}
    normal = test[test["label"] == "0"]["payload"].tolist()
    groups["normal"] = pd.DataFrame({"payload": normal, "original": ""})
    orig = ev.drop_duplicates("req_id")["original"].tolist()
    groups["attack: original form"] = pd.DataFrame({"payload": orig, "original": ""})
    for tech, g in ev.groupby("technique"):
        groups[f"attack: {tech}"] = pd.DataFrame(
            {"payload": g["mutated"].tolist(), "original": g["original"].tolist()})
    return groups

def score(variant, payload):
    parts = payload.split(" ", 3)
    if len(parts) != 4:
        return None
    m, p, q, b = parts
    data = json.dumps({"method": m, "path": p, "query": q, "body": b}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:8001/predict?variant={variant}", data=data,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)["score"]

groups = load()
threshold = st.sidebar.slider("Block threshold", 0.05, 0.95, 0.5, 0.05)
group = st.selectbox("Request group", list(groups))
df = groups[group]

if st.session_state.get("group") != group:
    st.session_state.group = group
    st.session_state.i = 0
c1, c2, c3 = st.columns(3)
if c1.button("Previous"):
    st.session_state.i = max(0, st.session_state.i - 1)
if c2.button("Next"):
    st.session_state.i = min(len(df) - 1, st.session_state.i + 1)
if c3.button("Random"):
    st.session_state.i = random.randrange(len(df))

i = st.session_state.i
row = df.iloc[i]
st.write(f"Request {i + 1} of {len(df)}")
st.caption("Request as sent (METHOD path query body):")
st.code(row["payload"], language="text")

forms = [("this request", row["payload"])]
if row["original"] and row["original"] != row["payload"]:
    forms.insert(0, ("original, undisguised", row["original"]))

try:
    rows = []
    for label, payload in forms:
        b, h = score("baseline", payload), score("hardened", payload)
        if b is None:
            continue
        rows.append({"form": label, "baseline": round(b, 3),
                     "baseline decision": "BLOCK" if b >= threshold else "allow",
                     "hardened": round(h, 3),
                     "hardened decision": "BLOCK" if h >= threshold else "allow"})
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
except Exception as e:
    st.error(f"Could not reach the model service on port 8001. Is FastAPI running? ({e})")
    st.stop()

st.caption("Text the hardened model sees after normalization:")
st.code(normalize(row["payload"]), language="text")