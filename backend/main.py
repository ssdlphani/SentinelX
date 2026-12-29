import hashlib
import re

from fastapi.responses import StreamingResponse
from backend.report_generator import generate_report
from fastapi import FastAPI, UploadFile, File, HTTPException, Query
from starlette.concurrency import run_in_threadpool

from backend.virustotal import scan_hash
from backend.features import extract_features
from backend.hybrid import hybrid_scan

from backend.database import (
    init_db,
    save_scan,
    get_history,
    get_scan,
    delete_scan,
    get_stats
)


app = FastAPI(
    title="SentinelX",
    description="Explainable AI Malware Detection",
    version="0.9.2"
)

init_db()

MAX_FILE_SIZE = 32 * 1024 * 1024


# Home endpoint

@app.get("/")
def home():
    return {
        "application": "SentinelX",
        "version": "0.9.2",
        "status": "online"
    }


# Health check

@app.get("/health")
def health():
    return {"status": "healthy"}


# VirusTotal hash lookup

@app.get("/scan/hash/{file_hash}")
async def hash_scan(file_hash: str):

    if not re.fullmatch(r"[a-fA-F0-9]{64}", file_hash):
        raise HTTPException(400, "Invalid SHA-256 hash")

    return await scan_hash(file_hash.lower())


# VirusTotal file scan

@app.post("/scan/file")
async def file_scan(file: UploadFile = File(...)):

    hasher = hashlib.sha256()
    size = 0

    try:
        while chunk := await file.read(1024 * 1024):

            size += len(chunk)

            if size > MAX_FILE_SIZE:
                raise HTTPException(413, "File exceeds 32 MB")

            hasher.update(chunk)

        file_hash = hasher.hexdigest()

        result = await scan_hash(file_hash)

        return {
            "uploaded_filename": file.filename,
            "uploaded_size": size,
            "analysis": result
        }

    finally:
        await file.close()


# Static file analysis

@app.post("/analyse/static")
async def static_analysis(file: UploadFile = File(...)):

    try:
        data = await file.read(MAX_FILE_SIZE + 1)

        if len(data) > MAX_FILE_SIZE:
            raise HTTPException(413, "File exceeds 32 MB")

        return {
            "filename": file.filename,
            "sha256": hashlib.sha256(data).hexdigest(),
            "features": extract_features(data)
        }

    finally:
        await file.close()


# Hybrid and offline scanning

@app.post("/scan/hybrid")
async def scan_hybrid(
    file: UploadFile = File(...),
    offline: bool = False
):

    try:
        data = await file.read(MAX_FILE_SIZE + 1)

        if len(data) > MAX_FILE_SIZE:
            raise HTTPException(413, "File exceeds 32 MB")

        if not data:
            raise HTTPException(400, "Empty file")

        result = await hybrid_scan(
            data,
            file.filename or "unknown",
            offline
        )

        scan_id = await run_in_threadpool(
            save_scan,
            result
        )

        result["scan_id"] = scan_id

        return result

    finally:
        await file.close()


# Retrieve scan history

@app.get("/history")
def history(
    search: str = "",
    risk: str = "",
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0)
):

    return get_history(search, risk, limit, offset)


# Retrieve individual scan details

@app.get("/history/{scan_id}")
def scan_details(scan_id: int):

    result = get_scan(scan_id)

    if result is None:
        raise HTTPException(404, "Scan not found")

    return result


# Delete a scan record

@app.delete("/history/{scan_id}")
def remove_scan(scan_id: int):

    if not delete_scan(scan_id):
        raise HTTPException(404, "Scan not found")

    return {
        "status": "deleted",
        "scan_id": scan_id
    }


# Historical threat statistics

@app.get("/stats")
def statistics():

    return get_stats()
@app.get("/reports/{scan_id}")
def download_report(scan_id: int):

    result = get_scan(scan_id)

    if result is None:
        raise HTTPException(
            status_code=404,
            detail="Scan not found"
        )

    pdf = generate_report(result)

    return StreamingResponse(
        pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition":
                f'attachment; filename="SentinelX_Report_{scan_id}.pdf"'
        }
    )