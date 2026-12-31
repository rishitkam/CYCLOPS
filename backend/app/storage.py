"""Persistence for jobs, records and evidence. SQLite by default, PostgreSQL if asked."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Iterable, Iterator

from sqlalchemy import (JSON, Column, Float, Integer, MetaData, String, Table, create_engine,
                        delete, func, insert, select, update)

STATE_DIR = Path(os.getenv("CYCLOPS_STATE_DIR",
                           str(Path(__file__).resolve().parents[2] / "var")))


def _normalise(url: str) -> str:
    scheme, _, rest = url.partition("://")
    return f"postgresql+psycopg://{rest}" if scheme in ("postgres", "postgresql") else url


class Storage:
    def __init__(self, url: str | None = None) -> None:
        if not (url or os.getenv("DATABASE_URL")):
            STATE_DIR.mkdir(parents=True, exist_ok=True)
        self.url = _normalise(url or os.getenv("DATABASE_URL")
                              or f"sqlite:///{STATE_DIR / 'cyclops.db'}")
        sqlite = self.url.startswith("sqlite")
        self.engine = create_engine(self.url, pool_pre_ping=True,
                                    connect_args={"check_same_thread": False} if sqlite else {})
        md = MetaData()
        self.jobs = Table(
            "pcap_jobs", md,
            Column("job_id", String(64), primary_key=True),
            Column("status", String(24), nullable=False),
            Column("progress", Integer, nullable=False),
            Column("source", String(512), nullable=False),
            Column("created_at", Float, nullable=False),
            Column("completed_at", Float),
            Column("error", String),
            Column("result", JSON),
        )
        self.records = Table(
            "detection_records", md,
            Column("kind", String(24), primary_key=True),
            Column("record_id", String(512), primary_key=True),
            Column("payload", JSON, nullable=False),
        )
        # Append-only by convention: the code below never updates or deletes either table.
        self.blocks = Table(
            "evidence_blocks", md,
            Column("block_index", Integer, primary_key=True, autoincrement=False),
            Column("payload", JSON, nullable=False),
        )
        self.bundles = Table(
            "evidence_bundles", md,
            Column("evidence_id", String(64), primary_key=True),
            Column("block_index", Integer, nullable=False),
            Column("bundle_index", Integer, nullable=False),
            Column("payload", JSON, nullable=False),
        )
        md.create_all(self.engine)

    @property
    def backend(self) -> str:
        return "postgresql" if self.url.startswith("postgresql") else "sqlite"

    # ---- jobs ----------------------------------------------------------------
    def upsert_job(self, job: dict[str, Any]) -> None:
        values = {c.name: job.get(c.name) for c in self.jobs.columns}
        with self.engine.begin() as c:
            hit = c.execute(update(self.jobs).where(self.jobs.c.job_id == job["job_id"])
                            .values(**values))
            if not hit.rowcount:
                c.execute(insert(self.jobs).values(**values))

    def load_jobs(self) -> list[dict[str, Any]]:
        with self.engine.connect() as c:
            return [dict(r) for r in c.execute(
                select(self.jobs).order_by(self.jobs.c.created_at)).mappings()]

    # ---- plain records -------------------------------------------------------
    def add_records(self, kind: str, records: Iterable[dict[str, Any]], id_key: str) -> None:
        rows = [{"kind": kind, "record_id": str(r[id_key]), "payload": r} for r in records]
        if rows:
            with self.engine.begin() as c:
                c.execute(insert(self.records), rows)

    def replace_records(self, kind: str, records: Iterable[dict[str, Any]], id_key: str) -> None:
        rows = [{"kind": kind, "record_id": str(r[id_key]), "payload": r} for r in records]
        with self.engine.begin() as c:
            c.execute(delete(self.records).where(self.records.c.kind == kind))
            if rows:
                c.execute(insert(self.records), rows)

    def load_records(self, kind: str) -> list[dict[str, Any]]:
        with self.engine.connect() as c:
            return list(c.execute(select(self.records.c.payload)
                                  .where(self.records.c.kind == kind)).scalars())

    def load_record(self, kind: str, record_id: str) -> dict[str, Any] | None:
        with self.engine.connect() as c:
            return c.execute(select(self.records.c.payload).where(
                self.records.c.kind == kind, self.records.c.record_id == record_id)).scalar()

    # ---- evidence ------------------------------------------------------------
    def append_evidence(self, block: dict[str, Any], bundles: list[dict[str, Any]]) -> None:
        """One transaction: a block and its bundles land together or not at all."""
        with self.engine.begin() as c:
            c.execute(insert(self.blocks).values(block_index=block["index"], payload=block))
            if bundles:
                c.execute(insert(self.bundles), bundles)

    def load_blocks(self) -> list[dict[str, Any]]:
        with self.engine.connect() as c:
            return list(c.execute(select(self.blocks.c.payload)
                                  .order_by(self.blocks.c.block_index)).scalars())

    def load_bundle(self, evidence_id: str) -> dict[str, Any] | None:
        with self.engine.connect() as c:
            row = c.execute(select(self.bundles).where(
                self.bundles.c.evidence_id == evidence_id)).mappings().first()
        return dict(row) if row else None

    def each_bundle(self) -> Iterator[dict[str, Any]]:
        with self.engine.connect() as c:
            yield from c.execution_options(yield_per=500).execute(select(self.bundles)).mappings()

    def count_bundles(self) -> int:
        with self.engine.connect() as c:
            return c.execute(select(func.count()).select_from(self.bundles)).scalar() or 0
