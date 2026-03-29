"""
SQLite-backed scan history using aiosqlite.
Stores scan metadata and full JSON results for historical comparison.
"""

import json
import uuid
from datetime import datetime
from pathlib import Path
import aiosqlite

from reconbot.utils.logger import get_logger

log = get_logger(__name__)

DB_PATH = Path("scans") / "reconbot.db"


class Database:
    """Async SQLite interface for scan persistence."""

    def __init__(self, db_path: Path = DB_PATH):
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    async def init(self) -> None:
        """Create tables if they don't exist."""
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id     TEXT PRIMARY KEY,
                    domain      TEXT NOT NULL,
                    started_at  TEXT NOT NULL,
                    completed_at TEXT,
                    duration_s  REAL,
                    risk_score  INTEGER,
                    risk_label  TEXT,
                    result_json TEXT
                )
            """)
            await db.execute(
                "CREATE INDEX IF NOT EXISTS idx_domain ON scans(domain)"
            )
            await db.commit()
        log.debug("Database initialised at %s", self.db_path)

    async def save_scan(self, result: "ScanResult") -> None:  # noqa: F821
        """Persist a completed scan result."""
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """INSERT OR REPLACE INTO scans
                   (scan_id, domain, started_at, completed_at, duration_s,
                    risk_score, risk_label, result_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    result.scan_id,
                    result.domain,
                    result.started_at.isoformat(),
                    result.completed_at.isoformat() if result.completed_at else None,
                    result.duration_seconds,
                    result.risk_score,
                    result.risk_label,
                    result.model_dump_json(),
                ),
            )
            await db.commit()
        log.debug("Scan %s saved to database", result.scan_id)

    async def get_scan(self, scan_id: str) -> dict | None:
        """Retrieve a scan by ID."""
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT * FROM scans WHERE scan_id = ?", (scan_id,)
            ) as cursor:
                row = await cursor.fetchone()
                if row:
                    return dict(row)
        return None

    async def list_scans(self, domain: str | None = None, limit: int = 50) -> list[dict]:
        """List recent scans, optionally filtered by domain."""
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            if domain:
                query = "SELECT scan_id, domain, started_at, risk_score, risk_label FROM scans WHERE domain = ? ORDER BY started_at DESC LIMIT ?"
                params = (domain, limit)
            else:
                query = "SELECT scan_id, domain, started_at, risk_score, risk_label FROM scans ORDER BY started_at DESC LIMIT ?"
                params = (limit,)
            async with db.execute(query, params) as cursor:
                rows = await cursor.fetchall()
                return [dict(r) for r in rows]

    @staticmethod
    def new_scan_id() -> str:
        return str(uuid.uuid4())[:8].upper()
