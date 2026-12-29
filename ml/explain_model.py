import joblib
import shap
import numpy as np
import pandas as pd

from pathlib import Path

bundle = joblib.load("models/sentinelx_v2.joblib")

model = bundle["model"]
calibrator = bundle["calibrator"]
features = bundle["features"]
threshold = bundle["threshold"]

explainer = shap.TreeExplainer(model)


def explain_prediction(feature_values):

    X = pd.DataFrame(
        [feature_values],
        columns=features
    )

    raw_score = model.predict(
        X, raw_score=True
    )

    probability = float(
        calibrator.predict_proba(
            raw_score.reshape(-1, 1)
        )[0, 1]
    )

    values = explainer.shap_values(X)

    if isinstance(values, list):
        values = values[1]

    values = np.asarray(values)

    if values.ndim == 3:
        values = values[:, :, 1]

    contributions = values[0]

    indicators = []

    for feature, value, contribution in zip(
        features,
        X.iloc[0],
        contributions
    ):

        indicators.append({
            "feature": feature,
            "value": float(value),
            "contribution": round(
                float(contribution), 6
            ),
            "direction": (
                "malicious"
                if contribution > 0
                else "benign"
                if contribution < 0
                else "neutral"
            )
        })

    indicators.sort(
        key=lambda item: abs(
            item["contribution"]
        ),
        reverse=True
    )

    return {
        "model_version": bundle["version"],
        "prediction": (
            "Malicious"
            if probability >= threshold
            else "Benign"
        ),
        "malware_probability": round(
            probability * 100, 2
        ),
        "threshold": threshold,
        "contribution_scale": "raw_model_score",
        "indicators": indicators[:10]
    }


if __name__ == "__main__":

    import json

    test = pd.read_csv(
        "data/processed_v2/test.csv"
    )

    for label in [0, 1]:

        sample = test[
            test["label"] == label
        ].iloc[0]

        result = explain_prediction(
            sample[features].to_dict()
        )

        result["actual_label"] = (
            "Malicious" if label == 1
            else "Benign"
        )

        print(json.dumps(result, indent=4))