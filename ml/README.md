# ml/ — Machine Learning Pipeline
## Member 1: ML Lead

This folder contains the full ML pipeline for the NIDS project using the **NSL-KDD** dataset.

### Quick Start

```bash
# 1. Install dependencies
pip install -r ml/requirements_ml.txt

# 2. Download NSL-KDD dataset (never commit these files)
python ml/download_data.py

# 3. Preprocess: encode, scale, SMOTE for U2R/R2L imbalance
python ml/src/preprocess.py

# 4. Train Random Forest + XGBoost (binary + 5-class)
python ml/src/train.py

# 5. Evaluate on KDDTest+ → generates ml/reports/metrics.md
python ml/src/evaluate.py

# 6. Build TreeSHAP explainers → saves to ml/models/
python ml/src/explain.py
```

### Folder Structure

```
ml/
├── download_data.py          ← fetches KDDTrain+.txt and KDDTest+.txt
├── requirements_ml.txt       ← pip dependencies
├── src/
│   ├── preprocess.py         ← label mapping, one-hot, scaling, SMOTE
│   ├── train.py              ← RF + XGBoost (binary + 5-class)
│   ├── evaluate.py           ← metrics, confusion matrix, metrics.md
│   ├── explain.py            ← TreeSHAP plots + saves explainer objects
│   └── predict.py            ← backend interface: predict(features_dict) → dict
├── notebooks/                ← Jupyter notebooks for EDA
├── models/                   ← saved .pkl files (gitignored)
├── data/                     ← raw + processed data (gitignored)
└── reports/                  ← metrics.md + confusion matrix PNGs
```

### Primary Target

| Attack Class | Target F1 |
|---|---|
| **U2R** (User-to-Root) | ≥ 0.90 |
| **R2L** (Remote-to-Local) | ≥ 0.90 |

U2R has only ~52 training samples. We handle this with SMOTE (targeting 500 synthetic samples) and `class_weight='balanced'`.

### Backend Interface (Member 2)

```python
from ml.src.predict import load_artifacts, predict

model, scaler, explainer, feature_names = load_artifacts()

result = predict(features_dict, model, scaler, explainer, feature_names)
# Returns:
# {
#   "predicted_class":   "R2L",
#   "binary_label":      1,
#   "confidence":        0.94,
#   "top_shap_features": [{"feature": "srv_count", "value": 1.0, "shap": 0.23}, ...]
# }
```

### Git Rules

- ❌ Never commit `ml/data/` (datasets)
- ❌ Never commit `ml/models/*.pkl` (trained models)
- ✅ Commit `ml/src/*.py`, `ml/reports/*.md`, `ml/reports/*.png`
- ✅ Share model files via Google Drive / GitHub Releases
