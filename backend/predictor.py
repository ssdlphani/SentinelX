import hashlib

from backend.features_v2 import extract_features_v2
from ml.explain_model import explain_prediction


def predict_file(data: bytes):

    features = extract_features_v2(data)

    result = explain_prediction(features)

    result["sha256"] = hashlib.sha256(data).hexdigest()
    result["file_size"] = len(data)
    result["feature_count"] = len(features)
    result["features"] = features
    result["analysis_type"] = "Static ML Analysis"

    return result