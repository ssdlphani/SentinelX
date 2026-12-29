import hashlib

from fastapi import HTTPException
from starlette.concurrency import run_in_threadpool

from backend.predictor import predict_file
from backend.virustotal import scan_hash


def assess_risk(ml, vt):

    ml_available = ml.get("status") == "completed"
    vt_available = vt.get("status") == "found"

    ml_malicious = (
        ml_available
        and ml.get("prediction") == "Malicious"
    )

    detections = vt.get("malicious", 0)
    suspicious = vt.get("suspicious", 0)

    assessed_engines = sum(
        vt.get(key, 0)
        for key in [
            "malicious",
            "suspicious",
            "harmless",
            "undetected"
        ]
    )

    vt_available = (
        vt_available and assessed_engines > 0
    )

    if vt_available and detections >= 5:

        if ml_malicious:
            return {
                "risk_level": "Critical",
                "reason": "Both engines indicate malware"
            }

        return {
            "risk_level": "High",
            "reason": "Multiple antivirus detections"
        }

    if ml_malicious:
        return {
            "risk_level": "High",
            "reason": "Local ML model indicates malware"
        }

    if vt_available and (
        detections > 0 or suspicious > 0
    ):
        return {
            "risk_level": "Medium",
            "reason": "Limited antivirus detections"
        }

    if ml_available:
        return {
            "risk_level": "Low",
            "reason": (
                "Neither engine flagged malware"
                if vt_available
                else "Local ML model indicates benign"
            )
        }

    if vt_available:
        return {
            "risk_level": "Low",
            "reason": "No antivirus detections reported"
        }

    return {
        "risk_level": "Unknown",
        "reason": "Insufficient analysis evidence"
    }


async def hybrid_scan(
    data: bytes,
    filename: str,
    offline: bool = False
):

    sha256 = hashlib.sha256(data).hexdigest()

    # Local machine learning analysis

    try:
        ml = await run_in_threadpool(
            predict_file, data
        )
        ml["status"] = "completed"

    except ValueError as error:
        ml = {
            "status": "unsupported",
            "message": str(error)
        }

    except Exception:
        ml = {
            "status": "error",
            "message": "Local ML analysis failed"
        }

    # External threat intelligence

    if offline:
        vt = {
            "status": "disabled",
            "message": "Offline mode enabled"
        }

    else:
        try:
            vt = await scan_hash(sha256)

        except HTTPException as error:
            vt = {
                "status": "unavailable",
                "message": str(error.detail)
            }

        except Exception:
            vt = {
                "status": "unavailable",
                "message": "Threat intelligence unavailable"
            }

    assessment = assess_risk(ml, vt)

    return {
        "filename": filename,
        "sha256": sha256,
        "file_size": len(data),
        "scan_mode": (
            "offline" if offline else "hybrid"
        ),
        "assessment": assessment,
        "ml_analysis": ml,
        "virustotal_analysis": vt
    }