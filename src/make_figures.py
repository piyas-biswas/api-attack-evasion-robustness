import numpy as np, pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

clean = pd.read_csv("results/defense_clean.csv").set_index("model")
esr = pd.read_csv("results/defense_esr.csv")
fpr = pd.read_csv("results/defense_fpr_control.csv")

ORDER = ["plain", "case", "urlenc", "dblenc", "sqlcomment", "whitespace"]
TRAINED = ["case", "urlenc", "sqlcomment"]
HELD = ["dblenc", "whitespace"]

models = list(clean.index)
E = esr.pivot(index="model", columns="technique", values="esr")[ORDER].loc[models] * 100
F = fpr.pivot(index="model", columns="form", values="fpr")[["original"] + ORDER].loc[models] * 100

summary = pd.DataFrame({
    "f1": clean["f1"],
    "recall": clean["recall"],
    "fpr_clean_pct": clean["fpr"] * 100,
    "esr_trained_pct": E[TRAINED].mean(axis=1),
    "esr_heldout_pct": E[HELD].mean(axis=1),
    "fpr_trained_pct": F[TRAINED].mean(axis=1),
    "fpr_heldout_pct": F[HELD].mean(axis=1),
}).round(3)
summary.to_csv("results/summary.csv")
print(summary.to_string())

def heat(ax, df, title, vmax=100):
    ax.imshow(df.values, cmap="Reds", vmin=0, vmax=vmax, aspect="auto")
    ax.set_xticks(range(df.shape[1]))
    ax.set_xticklabels(df.columns, rotation=45, ha="right")
    ax.set_yticks(range(df.shape[0]))
    ax.set_yticklabels(df.index)
    for i in range(df.shape[0]):
        for j in range(df.shape[1]):
            v = df.values[i, j]
            ax.text(j, i, f"{v:.1f}", ha="center", va="center", fontsize=7,
                    color="white" if v > 0.6 * vmax else "black")
    ax.set_title(title)

fig, axes = plt.subplots(1, 2, figsize=(15, 6.5))
heat(axes[0], E, "Evasion success rate (%) on injection attacks", vmax=35)
heat(axes[1], F, "False positive rate (%) on the same forms, normal traffic")
fig.suptitle("Trained forms: case, urlenc, sqlcomment. Held out: dblenc, whitespace.", fontsize=10)
fig.tight_layout()
fig.savefig("results/fig_esr_fpr.png", dpi=200)
print("saved results/fig_esr_fpr.png")