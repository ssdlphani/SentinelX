import sqlite3
from pathlib import Path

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


if __name__ == "__main__":
    init_db()
    print("SentinelX database initialized")
    print(DB_PATH)