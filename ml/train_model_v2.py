import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from lightgbm import LGBMClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
    roc_auc_score,
    brier_score_loss
)

FEATURES = [
    "file_size",
    "file_entropy",
    "section_count",
    "average_section_entropy",
    "library_count",
    "imports_count",
    "exports_count",
    "has_signature",
    "virtual_size",
    "has_debug",
    "has_relocations",
    "has_resources",
    "has_tls",
    "symbols_count",
    "max_section_entropy",
    "min_section_entropy",
    "zero_size_sections",
    "code_size",
    "headers_size",
    "heap_commit",
    "string_count",
    "average_string_length",
    "string_entropy"
]

print("Loading V2 datasets...")

train = pd.read_csv("data/processed_v2/train.csv")
test = pd.read_csv("data/processed_v2/test.csv")

X = train[FEATURES]
y = train["label"]

X_test = test[FEATURES]
y_test = test["label"]

# Split training data: 80% training, 10% calibration,
# 10% threshold validation

X_train, X_temp, y_train, y_temp = train_test_split(
    X, y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

X_cal, X_val, y_cal, y_val = train_test_split(
    X_temp, y_temp,
    test_size=0.50,
    random_state=42,
    stratify=y_temp
)

print("Training samples:", len(X_train))
print("Calibration samples:", len(X_cal))
print("Validation samples:", len(X_val))
print("Testing samples:", len(X_test))

model = LGBMClassifier(
    n_estimators=600,
    learning_rate=0.03,
    num_leaves=63,
    max_depth=12,
    min_child_samples=30,
    subsample=0.85,
    subsample_freq=1,
    colsample_bytree=0.85,
    reg_alpha=0.1,
    reg_lambda=0.1,
    random_state=42,
    n_jobs=-1,
    verbosity=-1
)

print("\nTraining SentinelX V2...")

model.fit(X_train, y_train)

# Probability calibration

print("\nCalibrating probabilities...")

cal_scores = model.predict(X_cal, raw_score=True)

calibrator = LogisticRegression()

calibrator.fit(
    cal_scores.reshape(-1, 1),
    y_cal
)


def predict_probability(data):
    scores = model.predict(data, raw_score=True)

    return calibrator.predict_proba(
        scores.reshape(-1, 1)
    )[:, 1]


# Threshold optimization on validation data only

print("\nOptimizing classification threshold...")

val_probs = predict_probability(X_val)

threshold_results = []

for threshold in np.arange(0.30, 0.96, 0.01):

    predictions = (val_probs >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_val, predictions, labels=[0, 1]
    ).ravel()

    threshold_results.append({
        "threshold": round(float(threshold), 2),
        "f1_score": float(f1_score(
            y_val, predictions, zero_division=0
        )),
        "recall": float(recall_score(
            y_val, predictions, zero_division=0
        )),
        "false_positive_rate": float(fp / (fp + tn))
    })

threshold_df = pd.DataFrame(threshold_results)

# Prefer low false positives while retaining recall

eligible = threshold_df[
    (threshold_df["false_positive_rate"] <= 0.05)
    & (threshold_df["recall"] >= 0.85)
]

if not eligible.empty:
    best = eligible.sort_values(
        "f1_score", ascending=False
    ).iloc[0]

    threshold_target_met = True

else:
    best = threshold_df.sort_values(
        "f1_score", ascending=False
    ).iloc[0]

    threshold_target_met = False

threshold = float(best["threshold"])

print("Selected threshold:", threshold)
print("Validation target met:", threshold_target_met)

# Evaluate on test dataset

print("\nEvaluating V2 model...")

probabilities = predict_probability(X_test)

predictions = (
    probabilities >= threshold
).astype(int)

tn, fp, fn, tp = confusion_matrix(
    y_test, predictions, labels=[0, 1]
).ravel()

metrics = {
    "model_version": "2.0",
    "algorithm": "LightGBM",
    "feature_count": len(FEATURES),
    "threshold": threshold,
    "calibrated": True,
    "validation_target_met": threshold_target_met,
    "accuracy": float(accuracy_score(
        y_test, predictions
    )),
    "precision": float(precision_score(
        y_test, predictions, zero_division=0
    )),
    "recall": float(recall_score(
        y_test, predictions, zero_division=0
    )),
    "f1_score": float(f1_score(
        y_test, predictions, zero_division=0
    )),
    "roc_auc": float(roc_auc_score(
        y_test, probabilities
    )),
    "brier_score": float(brier_score_loss(
        y_test, probabilities
    )),
    "false_positive_rate": float(fp / (fp + tn)),
    "false_negative_rate": float(fn / (fn + tp)),
    "true_negatives": int(tn),
    "false_positives": int(fp),
    "false_negatives": int(fn),
    "true_positives": int(tp),
    "training_samples": len(X_train),
    "calibration_samples": len(X_cal),
    "validation_samples": len(X_val),
    "testing_samples": len(X_test)
}

print("\nMODEL PERFORMANCE")

for key, value in metrics.items():
    print(f"{key}: {value}")

print("\nCLASSIFICATION REPORT")

print(classification_report(
    y_test,
    predictions,
    target_names=["Benign", "Malicious"],
    zero_division=0
))

# Feature importance

importance = pd.DataFrame({
    "feature": FEATURES,
    "importance": model.booster_.feature_importance(
        importance_type="gain"
    )
}).sort_values("importance", ascending=False)

print("\nFEATURE IMPORTANCE")
print(importance.to_string(index=False))

# Save model and reports

Path("models").mkdir(exist_ok=True)
Path("reports").mkdir(exist_ok=True)

joblib.dump(
    {
        "model": model,
        "calibrator": calibrator,
        "features": FEATURES,
        "threshold": threshold,
        "version": "2.0"
    },
    "models/sentinelx_v2.joblib"
)

with open("reports/metrics_v2.json", "w") as file:
    json.dump(metrics, file, indent=4)

importance.to_csv(
    "reports/feature_importance_v2.csv",
    index=False
)

threshold_df.to_csv(
    "reports/threshold_analysis_v2.csv",
    index=False
)

print("\nMODEL TRAINING COMPLETE")
print("Model: models/sentinelx_v2.joblib")
print("Metrics: reports/metrics_v2.json")