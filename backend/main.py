import hashlib
import re

from fastapi import FastAPI, UploadFile, File, HTTPException
from starlette.concurrency import run_in_threadpool

from backend.virustotal import scan_hash
from backend.features import extract_features
from backend.hybrid import hybrid_scan
from backend.database import init_db, save_scan


app = FastAPI(
    title="SentinelX",
    description="Explainable AI Malware Detection",
    version="0.9.1"
)

init_db()

MAX_FILE_SIZE = 32 * 1024 * 1024


@app.get("/")
def home():
    return {
        "application": "SentinelX",
        "version": "0.9.1",
        "status": "online"
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.get("/scan/hash/{file_hash}")
async def hash_scan(file_hash: str):

    if not re.fullmatch(r"[a-fA-F0-9]{64}", file_hash):
        raise HTTPException(400, "Invalid SHA-256 hash")

    return await scan_hash(file_hash.lower())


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