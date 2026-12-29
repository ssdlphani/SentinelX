
from backend.file_validator import validate_file
from backend.scan_limiter import acquire_scan, release_scan


def safe_scan(data: bytes, public=False):

    validate_file(data, public=public)

    if not acquire_scan():
        raise RuntimeError(
            "Scanner is busy. Please try again shortly."
        )

    try:

        from backend.predictor import predict_file

        result = predict_file(data)
        result["status"] = "completed"

        return result

    finally:

        release_scan()
