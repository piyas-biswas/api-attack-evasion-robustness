# Robustness of ML Detectors Against Evasion Attacks on Web APIs

A pilot study of machine-learning detectors for SQL injection and XSS in HTTP requests,
tested against request-level evasion and hardened with input normalization and adversarial
training. It includes a FastAPI detection service, an ASP.NET Core gateway and a Streamlit
monitoring dashboard.

**Status:** research prototype (v1.0). Not production software.

## Main finding

Low evasion rates can hide a model that flags anything unusual. On CSIC 2010, the detectors
reported 0% evasion for encoded attacks, but they also flagged 60-70% of *normal* traffic
written in the same encodings. Evasion success rate (ESR) is therefore reported together with
the false positive rate on the same transformed traffic.

## Architecture

```
client --> ASP.NET Core gateway --> FastAPI model service --> score
               |                                               
               +--> 403 Blocked, or request passes (200)
               +--> results/decisions.csv --> Streamlit dashboard
```

- `src/` research scripts (data, models, evasion engine, defenses, figures)
- `api/` FastAPI service (`/predict`, `baseline` and `hardened` variants)
- `gateway/` ASP.NET Core middleware (timeout, fail-open, redacted CSV logging)
- `results/` result tables and figures

## Data

CSIC 2010 HTTP dataset (Kaggle: "CSIC 2010 Web Application Attacks"). Not included in this
repository. Download `csic_database.csv` and place it in `data/raw/`.

Headers were dropped, because they are a known shortcut in this dataset. Exact duplicates
were removed: 61,065 raw rows became 25,598 requests (9,644 normal, 15,954 attacks).
Only 1,470 attacks are SQL injection and 984 are XSS. The rest are parameter tampering and
path probing, so ESR is computed on the injection attacks only (742 in the test split).

## Setup

```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## Reproduce the experiments

```
python src\load_csic.py
python src\split.py
python src\evasion_subset.py
python src\train_models.py
python src\build_evasion_set.py
python src\esr.py
python src\fpr_control.py
python src\train_normalized.py
python src\adv_train.py
python src\eval_all.py
python src\extra_attacks.py
python src\make_figures.py
```

All random seeds are fixed (42). Outputs are written to `results/`.

## Method

- **Detectors:** Logistic Regression and Random Forest on character n-gram TF-IDF, and XGBoost
  on handcrafted features. Stratified 70/30 split.
- **Evasion:** black-box, request-level disguises applied to values that carry the payload:
  `case`, `urlenc`, `dblenc`, `sqlcomment`, `whitespace`, plus `uniencode` and `versioned`
  (extra). A `plain` control rewrites the request with no disguise.
- **Metric:** ESR is the share of attacks the model originally caught that it misses after
  the disguise, with a Wilson confidence interval.
- **Defenses:** input normalization (repeated URL decoding, comment stripping, whitespace
  collapse, lowercasing) and adversarial training. Adversarial training rewrites every training
  request, normal and attack, with a random technique, so the disguise carries no label.
  Trained on `case`, `urlenc`, `sqlcomment`. Held out: `dblenc`, `whitespace`, `uniencode`,
  `versioned`.

## Results

Clean test metrics (attack class):

| Model | Precision | Recall | F1 | False positive rate |
|---|---|---|---|---|
| Logistic Regression (TF-IDF) | 0.988 | 0.977 | 0.982 | 2.0% |
| Random Forest (TF-IDF) | 0.973 | 0.976 | 0.975 | 4.5% |
| XGBoost (features) | 0.869 | 0.820 | 0.844 | 20.4% |

Baseline ESR (%) on 742 injection attacks:

| Model | plain (control) | case | urlenc | dblenc | sqlcomment | whitespace |
|---|---|---|---|---|---|---|
| Logistic Regression | 18.7 | 29.4 | 0.0 | 0.0 | 18.7 | 25.2 |
| Random Forest | 8.2 | 11.4 | 0.0 | 0.0 | 9.8 | 11.0 |
| XGBoost | 8.1 | 4.2 | 0.0 | 0.0 | 0.0 | 5.6 |

The `plain` control already evades 18.7% for Logistic Regression, so most of the evasion
comes from rewriting the request, not from the disguise itself.

![ESR and false positive rate on the same forms](results/fig_esr_fpr.png)

Live replay through the gateway (100 requests per group, single client, local machine):

| Group | Baseline blocked | Hardened blocked |
|---|---|---|
| original attacks | 100% | 100% |
| rewritten, no disguise | 75% | 100% |
| case | 71% | 100% |
| sqlcomment | 82% | 100% |
| whitespace | 77% | 100% |
| normal requests blocked | 2% | 4% |

Mean latency was about 3 ms per request. Each group has only 100 requests, so these rates
are approximate (a rate near 25% has a 95% interval of roughly 17-34%).

See `results/summary.csv`, `results/esr.csv`, `results/defense_*.csv` and `results/extra_esr.csv`
for the full tables.

## Run the prototype

```
python -m uvicorn api.main:app --port 8001
cd gateway
dotnet run --urls http://localhost:5000
python src\replay.py hardened 100
streamlit run src\dashboard.py
```

The model variant (`baseline` or `hardened`) is set in `gateway/appsettings.json`. Restart
the gateway after changing it, and check the `variant=` value in its log.
`python src\replay_direct.py 100` scores both models through FastAPI without the gateway.
`streamlit run src\tester.py --server.port 8502` tests single requests.

## Limitations

- CSIC 2010 is old and synthetic. Its injection attacks repeat a few templates, and attack
  and normal traffic differ in encoding style (for example `%25` appears in 13.6% of attacks
  and in no normal training request), so the models partly learn style.
- ESR near 0% for the normalized models comes from the normalizer undoing the same
  transformations used to build the attacks. It is not a general robustness result.
- Models trained with adversarial training did not generalize to unseen encodings: false
  positives stayed high on `dblenc` and `uniencode`.
- The combined normalization-plus-adversarial-training model was not compared against a
  data-duplication control.
- Disguised attacks were checked to keep the same payload after decoding. They were not run
  against a vulnerable server. `%u` encoding and `/*!50000...*/` comments also depend on the
  backend (IIS and MySQL).
- One dataset, one split, one seed. The detector was not tested on a real API and is not
  expected to transfer without retraining.
- Decisions are logged to a local CSV with sensitive form values redacted. Direct inserts
  into the free hosted Oracle workspace were blocked by the provider, so Oracle is not used.

## Future work

Real traffic collection, additional datasets (for example SR-BH 2020), a ModSecurity/OWASP CRS
baseline, adaptive and gradient-based attacks, deep learning detectors, and verification of
disguised attacks against a running vulnerable application.