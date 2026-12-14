
import sqlite3
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "users.db"

def create_history_table():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT,
            prediction TEXT,
            threat_score INTEGER,
            scan_date TEXT
        )
    """)

    conn.commit()
    conn.close()


def save_scan(email, prediction, threat_score):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO scan_history
        (email, prediction, threat_score, scan_date)
        VALUES (?, ?, ?, ?)
    """, (
        email,
        prediction,
        threat_score,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    conn.commit()
    conn.close()


def get_history(email):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT id, prediction, threat_score, scan_date
        FROM scan_history
        WHERE email = ?
        ORDER BY id DESC
    """, (email,))

    records = cursor.fetchall()
    conn.close()
    return records
