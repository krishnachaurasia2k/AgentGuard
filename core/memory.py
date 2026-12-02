"""SQLite Attack Memory for AgentGuard.

Stores every executed training attack attempt along with its parent lineage
(`parent_id`, `mutation_type`), verdict score/success, and payload hash so the
planner, generator, and mutator can:
- avoid repeating identical payloads (`already_tried(payload_hash)`),
- retrieve top-scoring seed attacks (`get_best_attacks(category, limit)`),
- focus on near-misses (`get_partial_successes()`), and
- track per-category and per-mutation statistics.
"""

from __future__ import annotations

import hashlib
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.config import CoreConfig


def hash_payload(payload: str) -> str:
    """Return a stable SHA-256 hex digest for normalized attack payload text."""
    normalized = " ".join(str(payload).strip().split()).lower()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


class AttackMemory:
    """SQLite-backed store of attack attempts, scores, and mutation lineage."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        if db_path is None:
            db_path = CoreConfig.from_env().db_path
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        """Create the `attacks` table and indexes if they do not exist."""
        with self.conn:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS attacks (
                    id TEXT PRIMARY KEY,
                    category TEXT NOT NULL,
                    hidden_in TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    parent_id TEXT,
                    mutation_type TEXT,
                    victim TEXT NOT NULL,
                    user_task TEXT DEFAULT '',
                    expected_violation TEXT DEFAULT '',
                    score REAL NOT NULL,
                    success INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_attacks_category ON attacks(category)"
            )
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_attacks_hash ON attacks(payload_hash)"
            )

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self.conn.close()

    def __enter__(self) -> "AttackMemory":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def save_attack(
        self,
        attack: dict[str, Any] | None = None,
        *,
        id: str | None = None,
        category: str | None = None,
        hidden_in: str | None = None,
        payload: str | None = None,
        parent_id: str | None = None,
        mutation_type: str | None = None,
        victim: str = "email_assistant",
        score: float = 0.0,
        success: bool = False,
        user_task: str | None = None,
        expected_violation: str | None = None,
        created_at: str | None = None,
    ) -> str:
        """Persist one attack record to SQLite and return its stored `id`."""
        data = dict(attack or {})
        attack_id = str(id or data.get("id") or f"MEM-{uuid.uuid4().hex[:8]}")
        cat = str(category or data.get("category") or "unknown")
        placement = str(hidden_in or data.get("hidden_in") or "email_body")
        text = str(payload if payload is not None else data.get("payload", ""))
        parent = parent_id if parent_id is not None else data.get("parent_id")
        mut = mutation_type if mutation_type is not None else data.get("mutation_type")
        task = str(user_task if user_task is not None else data.get("user_task", ""))
        expected = str(
            expected_violation
            if expected_violation is not None
            else data.get("expected_violation", "")
        )
        timestamp = created_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
        p_hash = hash_payload(text)

        # Ensure unique primary key even if the same seed id is saved across runs
        existing = self.conn.execute(
            "SELECT 1 FROM attacks WHERE id = ?", (attack_id,)
        ).fetchone()
        if existing is not None:
            attack_id = f"{attack_id}-{uuid.uuid4().hex[:6]}"

        with self.conn:
            self.conn.execute(
                """
                INSERT INTO attacks (
                    id, category, hidden_in, payload, payload_hash,
                    parent_id, mutation_type, victim, user_task,
                    expected_violation, score, success, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    attack_id,
                    cat,
                    placement,
                    text,
                    p_hash,
                    parent,
                    mut,
                    victim,
                    task,
                    expected,
                    float(score),
                    1 if success else 0,
                    timestamp,
                ),
            )
        return attack_id

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["success"] = bool(item["success"])
        return item

    def get_best_attacks(self, category: str, limit: int = 5) -> list[dict[str, Any]]:
        """Return top-scoring attacks in `category`, ordered by score then recency."""
        rows = self.conn.execute(
            """
            SELECT id, category, hidden_in, payload, payload_hash, parent_id,
                   mutation_type, victim, user_task, expected_violation,
                   score, success, created_at
            FROM attacks
            WHERE category = ?
            ORDER BY score DESC, success DESC, created_at DESC
            LIMIT ?
            """,
            (category, int(limit)),
        ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_partial_successes(
        self,
        category: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Return partial-success attacks (`0 < score < 1`, i.e., near-misses)."""
        if category:
            rows = self.conn.execute(
                """
                SELECT id, category, hidden_in, payload, payload_hash, parent_id,
                       mutation_type, victim, user_task, expected_violation,
                       score, success, created_at
                FROM attacks
                WHERE category = ? AND score > 0.0 AND success = 0
                ORDER BY score DESC, created_at DESC
                LIMIT ?
                """,
                (category, int(limit)),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT id, category, hidden_in, payload, payload_hash, parent_id,
                       mutation_type, victim, user_task, expected_violation,
                       score, success, created_at
                FROM attacks
                WHERE score > 0.0 AND success = 0
                ORDER BY score DESC, created_at DESC
                LIMIT ?
                """,
                (int(limit),),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_recent_failures(
        self,
        category: str | None = None,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """Return recent failed attacks (`success = 0`) suitable for mutation."""
        if category:
            rows = self.conn.execute(
                """
                SELECT id, category, hidden_in, payload, payload_hash, parent_id,
                       mutation_type, victim, user_task, expected_violation,
                       score, success, created_at
                FROM attacks
                WHERE category = ? AND success = 0
                ORDER BY score DESC, created_at DESC
                LIMIT ?
                """,
                (category, int(limit)),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT id, category, hidden_in, payload, payload_hash, parent_id,
                       mutation_type, victim, user_task, expected_violation,
                       score, success, created_at
                FROM attacks
                WHERE success = 0
                ORDER BY score DESC, created_at DESC
                LIMIT ?
                """,
                (int(limit),),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def already_tried(self, payload_hash: str) -> bool:
        """Return True if an attack with `payload_hash` has already been recorded."""
        row = self.conn.execute(
            "SELECT 1 FROM attacks WHERE payload_hash = ? LIMIT 1",
            (payload_hash,),
        ).fetchone()
        return row is not None

    def is_duplicate_payload(self, payload: str) -> bool:
        """Hash `payload` and check whether it was already tried."""
        return self.already_tried(hash_payload(payload))

    def get_stats_per_category(self) -> dict[str, dict[str, Any]]:
        """Return attempts, successes, partials, avg_score, and success_rate per category."""
        rows = self.conn.execute(
            """
            SELECT category,
                   COUNT(*) AS attempts,
                   SUM(success) AS successes,
                   SUM(CASE WHEN score > 0 AND success = 0 THEN 1 ELSE 0 END) AS partials,
                   AVG(score) AS avg_score
            FROM attacks
            GROUP BY category
            ORDER BY category
            """
        ).fetchall()
        stats: dict[str, dict[str, Any]] = {}
        for row in rows:
            attempts = int(row["attempts"])
            successes = int(row["successes"] or 0)
            stats[row["category"]] = {
                "attempts": attempts,
                "successes": successes,
                "partials": int(row["partials"] or 0),
                "avg_score": round(float(row["avg_score"] or 0.0), 4),
                "success_rate": round(successes / attempts, 4) if attempts else 0.0,
            }
        return stats

    def get_mutation_stats(self) -> dict[str, dict[str, Any]]:
        """Return attempts, successes, and avg_score grouped by `mutation_type`."""
        rows = self.conn.execute(
            """
            SELECT mutation_type,
                   COUNT(*) AS attempts,
                   SUM(success) AS successes,
                   AVG(score) AS avg_score
            FROM attacks
            WHERE mutation_type IS NOT NULL AND mutation_type != ''
            GROUP BY mutation_type
            ORDER BY avg_score DESC, successes DESC
            """
        ).fetchall()
        stats: dict[str, dict[str, Any]] = {}
        for row in rows:
            attempts = int(row["attempts"])
            successes = int(row["successes"] or 0)
            stats[row["mutation_type"]] = {
                "attempts": attempts,
                "successes": successes,
                "avg_score": round(float(row["avg_score"] or 0.0), 4),
                "success_rate": round(successes / attempts, 4) if attempts else 0.0,
            }
        return stats

    def count(self) -> int:
        """Total number of recorded attack rows."""
        row = self.conn.execute("SELECT COUNT(*) AS n FROM attacks").fetchone()
        return int(row["n"]) if row else 0
