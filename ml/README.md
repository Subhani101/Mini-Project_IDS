# ml/ — Machine Learning Pipeline
## Member 1: ML Lead

Full ML pipeline for the NIDS project trained on **NSL-KDD** (`KDDTrain` / `KDDTest`), supporting **Random Forest**, **XGBoost**, **BiLSTM**, and **Tabular Transformer** across Binary and 5-Class scopes (`Normal`, `DoS`, `Probe`, `R2L`, `U2R`), with **TreeSHAP** and **Captum DeepLIFT** explainability.

---

### Quick Start

```bash
# 1. Install dependencies (includes pyarrow, torch, captum, shap, pytest)
pip install -r ml/requirements_ml.txt

# 2. Download NSL-KDD raw .txt dataset (optional if archive/*.parquet is present)
python ml/download_data.py

# 3. Preprocess: unify labels, engineer features, align & scale, SMOTE (R2L->10k, U2R->5k)
python ml/src/preprocess.py

# 4. Train tree models (RF + XGBoost, binary + 5-class)
python ml/src/train.py

# 5. Train deep models (PyTorch BiLSTM + Transformer, binary + 5-class)
python ml/src/train_deep.py

# 6. Build TreeSHAP explainers & plots
python ml/src/explain.py

# 7. Evaluate all 4 architectures (KDDTest + 5-Fold CV) -> generates ml/reports/metrics.md
python ml/src/evaluate.py

# 8. Smoke-test inference + generate ml/reports/sample_predictions.json
python ml/src/predict.py

# 9. Run ML unit/smoke tests
pytest ml/tests/test_ml.py -v
```

---

### Folder Structure

```
ml/
├── download_data.py          <- fetches KDDTrain+.txt and KDDTest+.txt
├── loadunderscoredata.py     <- parquet loader, unified 40-label map, feature engineering, StandardScaler
├── requirements_ml.txt       <- pip dependencies
├── src/
│   ├── preprocess.py         <- train/test alignment, SMOTE (R2L=10000, U2R=5000), .npz export
│   ├── train.py              <- Random Forest + XGBoost (binary + 5-class)
│   ├── deep_models.py        <- BiLSTMClassifier, TabTransformerClassifier, DeepLIFT wrapper
│   ├── train_deep.py         <- PyTorch training for LSTM + Transformer (binary + 5-class)
│   ├── evaluate.py           <- KDDTest + 5-Fold CV metrics, confusion matrices, metrics.md
│   ├── explain.py            <- TreeSHAP explainers & global feature importance plots
│   └── predict.py            <- backend interface: predict(), predict_batch(), sample export
├── tests/
│   └── test_ml.py            <- pytest suite for preprocessing, inference, batch & explainers
├── notebooks/
│   └── 01_eda.ipynb          <- EDA: class imbalance, zero-day test sub-types, model comparison
├── models/                   <- saved .pkl and .pt artifacts (gitignored)
├── data/                     <- raw + processed data (gitignored)
└── reports/                  <- metrics.md, metrics.json, sample_predictions.json, PNG plots
```

---

### Model Comparison (`KDDTest` & 5-Fold CV)

See [ml/reports/metrics.md](reports/metrics.md) for the full breakdown:
- **Best Binary (`KDDTest`):** `LSTM Binary` (`0.8173` accuracy, `0.8172` Macro F1)
- **Best 5-Class (`KDDTest`, zero-day sub-types):** `XGB 5-Class` (`0.8048` accuracy, `0.6969` Macro F1, `0.6116` U2R F1)
- **5-Fold Stratified CV (`KDDTrain`, known-attack distribution):** `XGB 5-Class` (`0.9991` accuracy, `0.9838` R2L F1, `0.7429` U2R F1)

---

### Backend Interface (Member 2)

```python
from ml.src.predict import load_artifacts, predict, predict_batch

# model_type: "xgb" | "rf" | "lstm" | "transformer"
# scope:      "5class" | "binary"
model, scaler, explainer, feature_names = load_artifacts(model_type="xgb", scope="5class")

# Single-row inference + attribution (TreeSHAP for xgb/rf, DeepLIFT for lstm/transformer)
result = predict(features_dict, model, scaler, explainer, feature_names, top_n=5, calibrate=True)
# {
#   "predicted_class":   "Normal",
#   "binary_label":      0,
#   "confidence":        0.9999,
#   "explainer":         "TreeSHAP",
#   "top_shap_features": [{"feature": "service_http", "value": 1.0, "shap": 1.61}, ...]
# }

# Fast vectorized batch inference for CSV uploads (analyse-file.html)
batch_results = predict_batch(df_or_list_of_dicts, model, scaler, feature_names)
```

#### Recommended Priority Score Formula (with Member 2)
```python
SEVERITY = {"Normal": 0.0, "Probe": 0.4, "DoS": 0.7, "R2L": 0.85, "U2R": 1.0}
# priority_score in [0, 100]:
#   round(100 * (0.5 * SEVERITY[predicted_class] + 0.35 * confidence + 0.15 * min(repeat_count / 10, 1.0)), 2)
```

---

### Git Rules

- Never commit `archive/`, `ml/data/`, `ml/models/*.pkl`, or `ml/models/*.pt`
- Commit `ml/src/*.py`, `ml/tests/*.py`, `ml/notebooks/*.ipynb`, `ml/reports/*`
- Share trained `ml/models/` + `ml/data/processed/feature_names.txt` with Backend via Google Drive / GitHub Releases
