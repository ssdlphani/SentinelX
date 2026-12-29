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
def get_history(search="", risk="", limit=50, offset=0):
    conn = get_connection()

    try:
        query = """
            SELECT id, filename, sha256, file_size,
                   scan_mode, risk_level, prediction,
                   malware_probability, vt_malicious,
                   vt_total, scanned_at
            FROM scans
            WHERE 1=1
        """

        params = []

        if search:
            query += " AND (filename LIKE ? OR sha256 LIKE ?)"
            params.extend([f"%{search}%", f"%{search}%"])

        if risk:
            query += " AND risk_level = ?"
            params.append(risk)

        query += " ORDER BY id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        rows = conn.execute(query, params).fetchall()

        return [dict(row) for row in rows]

    finally:
        conn.close()


def get_scan(scan_id):
    conn = get_connection()

    try:
        row = conn.execute(
            "SELECT * FROM scans WHERE id = ?",
            (scan_id,)
        ).fetchone()

        if row is None:
            return None

        result = json.loads(row["result_json"])
        result["scan_id"] = row["id"]
        result["scanned_at"] = row["scanned_at"]

        return result

    finally:
        conn.close()


def delete_scan(scan_id):
    conn = get_connection()

    try:
        cursor = conn.execute(
            "DELETE FROM scans WHERE id = ?",
            (scan_id,)
        )

        conn.commit()

        return cursor.rowcount > 0

    finally:
        conn.close()


def get_stats():
    conn = get_connection()

    try:
        total = conn.execute(
            "SELECT COUNT(*) FROM scans"
        ).fetchone()[0]

        risks = {
            "Low": 0,
            "Medium": 0,
            "High": 0,
            "Critical": 0,
            "Unknown": 0
        }

        rows = conn.execute("""
            SELECT risk_level, COUNT(*) AS count
            FROM scans
            GROUP BY risk_level
        """).fetchall()

        for row in rows:
            risks[row["risk_level"]] = row["count"]

        modes = conn.execute("""
            SELECT scan_mode, COUNT(*) AS count
            FROM scans
            GROUP BY scan_mode
        """).fetchall()

        return {
            "total_scans": total,
            "risk_distribution": risks,
            "scan_modes": {
                row["scan_mode"]: row["count"]
                for row in modes
            }
        }

    finally:
        conn.close()
if __name__ == "__main__":
    init_db()
    print("SentinelX database initialized")
    print(DB_PATH)