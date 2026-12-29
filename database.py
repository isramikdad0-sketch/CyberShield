"""
database.py - Persistent SQLite Scan History Module for CyberShield.

Purpose:
    Stores and retrieves URL scan results locally using Python's built-in
    SQLite database engine (`sqlite3`).

Security Practices:
    - Uses parameterized SQL queries (`?` placeholders) everywhere to prevent
      SQL injection vulnerabilities.
    - Stores sanitized URLs (sensitive query parameters redacted beforehand).
    - Never stores passwords, cookies, IP addresses of the user, or raw HTML.
"""

from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
from typing import Dict, Iterator, List, Optional

import pandas as pd

from detector import ScanResult

# Default database location inside the CyberShield/data/ folder.
DEFAULT_DB_PATH = Path(__file__).resolve().parent / "data" / "cybershield_history.db"


@contextmanager
def _get_connection(db_path: Path | str = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    """
    Open a SQLite connection as a context manager that ALWAYS closes the file handle.

    Note: Python's built-in `with sqlite3.connect(...) as conn:` commits or rolls back
    transactions, but does NOT close the connection. Closing explicitly is safer and
    avoids locked-file errors on Windows.
    """
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | str = DEFAULT_DB_PATH) -> None:
    """
    Create the `scans` table if it does not already exist.
    Safe to call on every application startup.
    """
    create_table_sql = """
    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT NOT NULL,
        domain TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        classification TEXT NOT NULL,
        triggered_count INTEGER NOT NULL DEFAULT 0,
        triggered_rules TEXT NOT NULL DEFAULT '[]',
        url_redacted INTEGER NOT NULL DEFAULT 0
    );
    """
    with _get_connection(db_path) as conn:
        conn.execute(create_table_sql)
        conn.commit()


def save_scan(result: ScanResult, db_path: Path | str = DEFAULT_DB_PATH) -> int:
    """
    Save a sanitized `ScanResult` record to SQLite and return its row ID.
    """
    init_db(db_path)
    triggered_names = [rule.name for rule in result.triggered_rules]
    insert_sql = """
    INSERT INTO scans (
        url, domain, timestamp, risk_score, classification,
        triggered_count, triggered_rules, url_redacted
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?);
    """
    with _get_connection(db_path) as conn:
        cursor = conn.execute(
            insert_sql,
            (
                result.sanitized_url,
                result.domain,
                result.timestamp,
                int(result.risk_score),
                result.classification,
                len(triggered_names),
                json.dumps(triggered_names),
                1 if result.url_redacted else 0,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_scan_history(
    limit: Optional[int] = None,
    classification_filter: Optional[str] = None,
    search_query: Optional[str] = None,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> List[Dict[str, object]]:
    """
    Retrieve saved scan records ordered newest-first.

    Supports optional classification filtering, text search (on URL or domain),
    and row limits using safe parameterized queries.
    """
    init_db(db_path)
    query = "SELECT * FROM scans"
    conditions: List[str] = []
    params: List[object] = []

    if classification_filter and classification_filter != "All":
        conditions.append("classification = ?")
        params.append(classification_filter)

    if search_query and search_query.strip():
        like_term = f"%{search_query.strip()}%"
        conditions.append("(url LIKE ? OR domain LIKE ? OR triggered_rules LIKE ?)")
        params.extend([like_term, like_term, like_term])

    if conditions:
        query += " WHERE " + " AND ".join(conditions)

    query += " ORDER BY id DESC"

    if limit is not None and limit > 0:
        query += " LIMIT ?"
        params.append(int(limit))

    with _get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()

    records: List[Dict[str, object]] = []
    for row in rows:
        try:
            rules_list = json.loads(row["triggered_rules"])
        except (TypeError, json.JSONDecodeError):
            rules_list = []

        records.append(
            {
                "id": row["id"],
                "url": row["url"],
                "domain": row["domain"],
                "timestamp": row["timestamp"],
                "risk_score": row["risk_score"],
                "classification": row["classification"],
                "triggered_count": row["triggered_count"],
                "triggered_rules": rules_list,
                "triggered_rules_text": ", ".join(rules_list) if rules_list else "None",
                "url_redacted": bool(row["url_redacted"]),
            }
        )
    return records


def get_history_dataframe(
    classification_filter: Optional[str] = None,
    search_query: Optional[str] = None,
    limit: Optional[int] = None,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> pd.DataFrame:
    """Return scan history as a Pandas DataFrame ready for charts and CSV export."""
    records = get_scan_history(
        limit=limit,
        classification_filter=classification_filter,
        search_query=search_query,
        db_path=db_path,
    )
    if not records:
        return pd.DataFrame(
            columns=[
                "id", "url", "domain", "timestamp", "risk_score",
                "classification", "triggered_count", "triggered_rules_text", "url_redacted",
            ]
        )

    df = pd.DataFrame(records)
    return df[
        [
            "id", "url", "domain", "timestamp", "risk_score",
            "classification", "triggered_count", "triggered_rules_text", "url_redacted",
        ]
    ]


def get_dashboard_stats(db_path: Path | str = DEFAULT_DB_PATH) -> Dict[str, object]:
    """Compute aggregate KPI metrics for the Dashboard overview."""
    init_db(db_path)
    stats_sql = """
    SELECT
        COUNT(*) AS total,
        SUM(CASE WHEN classification = 'Low Risk' THEN 1 ELSE 0 END) AS low_risk,
        SUM(CASE WHEN classification = 'Suspicious' THEN 1 ELSE 0 END) AS suspicious,
        SUM(CASE WHEN classification = 'High Risk' THEN 1 ELSE 0 END) AS high_risk,
        AVG(risk_score) AS avg_score
    FROM scans;
    """
    with _get_connection(db_path) as conn:
        row = conn.execute(stats_sql).fetchone()

    total = int(row["total"] or 0)
    return {
        "total": total,
        "low_risk": int(row["low_risk"] or 0),
        "suspicious": int(row["suspicious"] or 0),
        "high_risk": int(row["high_risk"] or 0),
        "avg_score": round(float(row["avg_score"] or 0.0), 1) if total > 0 else 0.0,
    }


def export_history_csv(db_path: Path | str = DEFAULT_DB_PATH) -> bytes:
    """Export all scan history records to UTF-8 CSV bytes for download."""
    df = get_history_dataframe(db_path=db_path)
    export_df = df.rename(
        columns={
            "id": "Scan ID",
            "url": "URL",
            "domain": "Domain",
            "timestamp": "Timestamp",
            "risk_score": "Risk Score",
            "classification": "Classification",
            "triggered_count": "Triggered Rules Count",
            "triggered_rules_text": "Triggered Rules",
            "url_redacted": "Sensitive Params Redacted",
        }
    )
    return export_df.to_csv(index=False).encode("utf-8")


def clear_scan_history(db_path: Path | str = DEFAULT_DB_PATH) -> int:
    """Delete all rows from the scan history table and return how many were removed."""
    init_db(db_path)
    with _get_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM scans;")
        deleted = cursor.rowcount if cursor.rowcount is not None else 0
        # Reset auto-increment counter cleanly.
        conn.execute("DELETE FROM sqlite_sequence WHERE name = 'scans';")
        conn.commit()
    return max(0, int(deleted))
