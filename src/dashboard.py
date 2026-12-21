import os, time
import numpy as np, pandas as pd
import streamlit as st

CSV = "results/decisions.csv"
st.set_page_config(page_title="API attack detector", layout="wide")
st.title("API attack detector: live monitoring")

side = st.sidebar
auto = side.checkbox("Auto-refresh every 3 seconds", value=False)
side.button("Refresh now")

if not os.path.exists(CSV) or os.path.getsize(CSV) == 0:
    st.info("No log rows yet. Send some requests or run the replay script.")
    st.stop()

try:
    df = pd.read_csv(CSV)
except pd.errors.EmptyDataError:
    st.info("The log file is empty so far.")
    st.stop()
if df.empty:
    st.info("The log file has no rows yet.")
    st.stop()

df["ts"] = pd.to_datetime(df["ts"])
df["decision"] = np.where(df["blocked"] == 1, "blocked", "allowed")

variants = sorted(df["variant"].unique())
chosen = side.multiselect("Model variant", variants, default=variants)
df = df[df["variant"].isin(chosen)]
if df.empty:
    st.warning("No rows for the selected variant.")
    st.stop()

total = len(df)
blocked = int((df["blocked"] == 1).sum())
c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Requests", f"{total:,}")
c2.metric("Blocked", f"{blocked:,}")
c3.metric("Blocked share", f"{blocked / total:.1%}")
c4.metric("Mean score", f"{df['score'].mean():.3f}")
c5.metric("Latency p95 (ms)", f"{df['total_ms'].quantile(0.95):.0f}")

down = int((df["status"] != "ok").sum())
if down:
    st.warning(f"{down} requests were handled while the model service was unavailable.")

st.subheader("Allowed and blocked over time (UTC, per minute)")
per_min = (df.set_index("ts")
             .groupby([pd.Grouper(freq="1min"), "decision"]).size()
             .unstack(fill_value=0))
st.bar_chart(per_min)

left, right = st.columns(2)
with left:
    st.subheader("Decisions by model variant")
    st.dataframe(df.groupby(["variant", "decision"]).size().unstack(fill_value=0))
with right:
    st.subheader("Score distribution")
    st.bar_chart(pd.cut(df["score"], bins=np.linspace(0, 1, 11)).value_counts().sort_index()
                 .rename(lambda i: f"{i.left:.1f}-{i.right:.1f}"))

st.subheader("Latest blocked requests")
latest = (df[df["blocked"] == 1].sort_values("ts", ascending=False).head(50)
          [["ts", "method", "path", "excerpt", "variant", "score"]])
st.dataframe(latest, use_container_width=True)

if auto:
    time.sleep(3)
    st.rerun()