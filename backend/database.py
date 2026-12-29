import sqlite3
from pathlib import Path
import json
DB_PATH = Path(__file__).resolve().parent.parent / "sentinelx.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()

    try:
        conn.execute("PRAGMA journal_mode=WAL")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                scan_mode TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                prediction TEXT,
                malware_probability REAL,
                vt_malicious INTEGER,
                vt_total INTEGER,
                result_json TEXT NOT NULL,
                scanned_at TEXT NOT NULL
                    DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_sha256
            ON scans(sha256)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_scanned_at
            ON scans(scanned_at)
        """)

        conn.commit()

    finally:
        conn.close()
def save_scan(result):
    ml = result.get("ml_analysis", {})
    vt = result.get("virustotal_analysis", {})
    assessment = result.get("assessment", {})

    vt_total = None

    if vt.get("status") == "found":
        vt_total = sum(
            vt.get(key, 0)
            for key in [
                "malicious",
                "suspicious",
                "harmless",
                "undetected"
            ]
        )

    conn = get_connection()

    try:
        cursor = conn.execute("""
            INSERT INTO scans (
                filename,
                sha256,
                file_size,
                scan_mode,
                risk_level,
                prediction,
                malware_probability,
                vt_malicious,
                vt_total,
                result_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            result["filename"],
            result["sha256"],
            result["file_size"],
            result["scan_mode"],
            assessment.get("risk_level", "Unknown"),
            ml.get("prediction"),
            ml.get("malware_probability"),
            vt.get("malicious"),
            vt_total,
            json.dumps(result)
        ))

        conn.commit()
        return cursor.lastrowid

    finally:
        conn.close()

if __name__ == "__main__":
    init_db()
    print("SentinelX database initialized")
    print(DB_PATH)