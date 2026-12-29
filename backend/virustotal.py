import os
import httpx
from dotenv import load_dotenv
from fastapi import HTTPException

load_dotenv()

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3"


async def scan_hash(file_hash: str):
    if not API_KEY:
        raise HTTPException(500, "VirusTotal API key missing")

    headers = {"x-apikey": API_KEY}

    try:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(
                f"{BASE_URL}/files/{file_hash}",
                headers=headers
            )
    except httpx.RequestError:
        raise HTTPException(502, "VirusTotal connection failed")

    if response.status_code == 404:
        return {
            "sha256": file_hash,
            "status": "unknown",
            "message": "File not found in VirusTotal"
        }

    if response.status_code == 429:
        raise HTTPException(429, "VirusTotal rate limit exceeded")

    if response.status_code != 200:
        raise HTTPException(502, "VirusTotal request failed")

    attributes = response.json()["data"]["attributes"]
    stats = attributes.get("last_analysis_stats", {})

    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    total = sum(stats.values())

    return {
        "status": "found",
        "sha256": file_hash,
        "file_name": attributes.get("meaningful_name"),
        "file_type": attributes.get("type_description"),
        "file_size": attributes.get("size"),
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "total_engines": total,
        "detection_ratio": round(
            malicious / total * 100, 2
        ) if total else None,
        "reputation": attributes.get("reputation"),
        "malware_classification": attributes.get(
            "popular_threat_classification", {}
        ),
        "engine_results": attributes.get(
            "last_analysis_results", {}
        )
    }