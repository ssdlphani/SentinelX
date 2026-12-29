import json
from pathlib import Path

import joblib
import pandas as pd
from lightgbm import LGBMClassifier

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
    roc_auc_score
)

FEATURES = [
    "file_size",
    "file_entropy",
    "section_count",
    "average_section_entropy",
    "library_count",
    "imports_count",
    "exports_count",
    "has_signature"
]

print("Loading datasets...")

train = pd.read_csv("data/processed/train.csv")
test = pd.read_csv("data/processed/test.csv")

X_train = train[FEATURES]
y_train = train["label"]

X_test = test[FEATURES]
y_test = test["label"]

print("Training samples:", len(train))
print("Testing samples:", len(test))

model = LGBMClassifier(
    n_estimators=300,
    learning_rate=0.05,
    num_leaves=31,
    random_state=42,
    n_jobs=-1,
    verbosity=-1
)

print("\nTraining LightGBM model...")

model.fit(X_train, y_train)

print("\nEvaluating model...")

predictions = model.predict(X_test)
probabilities = model.predict_proba(X_test)[:, 1]

tn, fp, fn, tp = confusion_matrix(
    y_test, predictions, labels=[0, 1]
).ravel()

metrics = {
    "accuracy": float(accuracy_score(y_test, predictions)),
    "precision": float(precision_score(y_test, predictions)),
    "recall": float(recall_score(y_test, predictions)),
    "f1_score": float(f1_score(y_test, predictions)),
    "roc_auc": float(roc_auc_score(y_test, probabilities)),
    "false_positive_rate": float(fp / (fp + tn)),
    "true_negatives": int(tn),
    "false_positives": int(fp),
    "false_negatives": int(fn),
    "true_positives": int(tp),
    "training_samples": len(train),
    "testing_samples": len(test)
}

print("\nMODEL PERFORMANCE")

for key, value in metrics.items():
    print(f"{key}: {value}")

print("\nCLASSIFICATION REPORT")

print(classification_report(
    y_test,
    predictions,
    target_names=["Benign", "Malicious"]
))

print("\nFEATURE IMPORTANCE")

importance = pd.DataFrame({
    "feature": FEATURES,
    "importance": model.feature_importances_
}).sort_values("importance", ascending=False)

print(importance.to_string(index=False))

Path("models").mkdir(exist_ok=True)
Path("reports").mkdir(exist_ok=True)

joblib.dump(
    {
        "model": model,
        "features": FEATURES
    },
    "models/sentinelx_model.joblib"
)

with open("reports/metrics.json", "w") as file:
    json.dump(metrics, file, indent=4)

importance.to_csv(
    "reports/feature_importance.csv",
    index=False
)

print("\nMODEL TRAINING COMPLETE")
print("Model saved: models/sentinelx_model.joblib")
print("Metrics saved: reports/metrics.json")