import sys, json, urllib.request
sys.path.insert(0, "src")
import streamlit as st
from normalize import normalize

st.set_page_config(page_title="Request tester", layout="wide")
st.title("Test one request against both detectors")

PRESETS = {
    "normal: add to cart": ("POST", "/tienda1/publico/anadir.jsp", "",
        "id=3&nombre=Vino+Rioja&precio=100&cantidad=55&B1=A%F1adir+al+carrito"),
    "normal: checkout": ("GET", "/tienda1/publico/pagar.jsp",
        "modo=insertar&precio=2672&B1=Pasar+por+caja", ""),
    "sqli plain": ("GET", "/tienda1/publico/autenticar.jsp",
        "modo=entrar&login=x';waitfor delay '0:0:15';--&pwd=a", ""),
    "sqli single-encoded": ("GET", "/tienda1/publico/autenticar.jsp",
        "modo=entrar&login=x%27%3Bwaitfor%20delay%20%270%3A0%3A15%27%3B--&pwd=a", ""),
    "sqli double-encoded": ("GET", "/tienda1/publico/autenticar.jsp",
        "modo=entrar&login=x%2527%253Bwaitfor%2520delay%2520%25270%253A0%253A15%2527%253B--&pwd=a", ""),
    "sqli mixed case": ("GET", "/tienda1/publico/autenticar.jsp",
        "modo=entrar&login=x%27%3BWaItFoR%20DeLaY%20%270%3A0%3A15%27%3B--&pwd=a", ""),
    "sqli comments for spaces": ("GET", "/tienda1/publico/autenticar.jsp",
        "modo=entrar&login=x%27%3Bwaitfor/**/delay/**/%270%3A0%3A15%27%3B--&pwd=a", ""),
    "xss mixed case + encoded": ("GET", "/tienda1/publico/pagar.jsp",
        "modo=insertar&precio=%3CSCRipt%3Ealert%281%29%3C%2FscrIPT%3E", ""),
    "custom (edit below)": ("GET", "/tienda1/publico/pagar.jsp", "", ""),
}

choice = st.selectbox("Preset", list(PRESETS))
m, p, q, b = PRESETS[choice]
method = st.selectbox("Method", ["GET", "POST", "PUT"], index=["GET", "POST", "PUT"].index(m))
path = st.text_input("Path", p, key=f"path_{choice}")
query = st.text_area("Query string (raw, as sent on the wire)", q, key=f"q_{choice}")
body = st.text_area("Body (raw)", b, key=f"b_{choice}")
threshold = st.slider("Block threshold", 0.05, 0.95, 0.5, 0.05)

def score(variant):
    data = json.dumps({"method": method, "path": path, "query": query, "body": body}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:8001/predict?variant={variant}", data=data,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)

if st.button("Check request", type="primary"):
    try:
        res = {v: score(v) for v in ("baseline", "hardened")}
    except Exception as e:
        st.error(f"Could not reach the model service on port 8001. Is FastAPI running? ({e})")
        st.stop()
    c1, c2 = st.columns(2)
    for col, v in zip((c1, c2), ("baseline", "hardened")):
        s = res[v]["score"]
        col.metric(f"{v} score", f"{s:.3f}")
        (col.error if s >= threshold else col.success)("BLOCKED" if s >= threshold else "ALLOWED")
    st.caption("Text the hardened model sees after normalization:")
    st.code(normalize(f"{method} {path} {query} {body}"), language="text")