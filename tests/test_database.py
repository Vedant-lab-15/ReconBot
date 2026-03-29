"""
Tests for the SQLite database layer.
Uses a temporary in-memory/temp-file database — no side effects.
"""

import asyncio
import tempfile
from datetime import datetime
from pathlib import Path

import pytest
import pytest_asyncio

from reconbot.core.database import Database
from reconbot.core.models import ScanResult, RiskLevel


@pytest.fixture
def tmp_db(tmp_path) -> Database:
    """Database backed by a temp file, cleaned up after each test."""
    return Database(db_path=tmp_path / "test.db")


@pytest.mark.asyncio
class TestDatabaseInit:
    async def test_init_creates_table(self, tmp_db):
        await tmp_db.init()
        import aiosqlite
        async with aiosqlite.connect(tmp_db.db_path) as db:
            async with db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='scans'"
            ) as cur:
                row = await cur.fetchone()
        assert row is not None

    async def test_init_idempotent(self, tmp_db):
        """Calling init() twice should not raise."""
        await tmp_db.init()
        await tmp_db.init()


@pytest.mark.asyncio
class TestSaveScan:
    async def test_save_and_retrieve(self, tmp_db):
        await tmp_db.init()
        result = ScanResult(
            scan_id="ABCD1234",
            domain="example.com",
            risk_score=42,
            risk_label=RiskLevel.MEDIUM,
            completed_at=datetime.utcnow(),
            duration_seconds=12.5,
        )
        await tmp_db.save_scan(result)
        row = await tmp_db.get_scan("ABCD1234")
        assert row is not None
        assert row["domain"] == "example.com"
        assert row["risk_score"] == 42
        assert row["risk_label"] == "medium"

    async def test_save_overwrites_on_duplicate_id(self, tmp_db):
        await tmp_db.init()
        result = ScanResult(scan_id="DUP00001", domain="example.com", risk_score=10)
        await tmp_db.save_scan(result)
        result.risk_score = 99
        await tmp_db.save_scan(result)  # should not raise (INSERT OR REPLACE)
        row = await tmp_db.get_scan("DUP00001")
        assert row["risk_score"] == 99

    async def test_get_nonexistent_returns_none(self, tmp_db):
        await tmp_db.init()
        row = await tmp_db.get_scan("DOESNOTEXIST")
        assert row is None


@pytest.mark.asyncio
class TestListScans:
    async def test_list_all_scans(self, tmp_db):
        await tmp_db.init()
        for i in range(3):
            r = ScanResult(scan_id=f"SCAN000{i}", domain=f"domain{i}.com")
            await tmp_db.save_scan(r)
        scans = await tmp_db.list_scans()
        assert len(scans) == 3

    async def test_list_filtered_by_domain(self, tmp_db):
        await tmp_db.init()
        await tmp_db.save_scan(ScanResult(scan_id="S1", domain="target.com"))
        await tmp_db.save_scan(ScanResult(scan_id="S2", domain="other.com"))
        await tmp_db.save_scan(ScanResult(scan_id="S3", domain="target.com"))
        scans = await tmp_db.list_scans(domain="target.com")
        assert len(scans) == 2
        assert all(s["domain"] == "target.com" for s in scans)

    async def test_list_respects_limit(self, tmp_db):
        await tmp_db.init()
        for i in range(10):
            await tmp_db.save_scan(ScanResult(scan_id=f"LIM0000{i}", domain="example.com"))
        scans = await tmp_db.list_scans(limit=3)
        assert len(scans) == 3

    async def test_list_empty_db(self, tmp_db):
        await tmp_db.init()
        scans = await tmp_db.list_scans()
        assert scans == []


class TestScanIdGeneration:
    def test_new_scan_id_is_8_chars(self):
        sid = Database.new_scan_id()
        assert len(sid) == 8

    def test_new_scan_id_is_uppercase(self):
        sid = Database.new_scan_id()
        assert sid == sid.upper()

    def test_new_scan_ids_are_unique(self):
        ids = {Database.new_scan_id() for _ in range(100)}
        assert len(ids) == 100
