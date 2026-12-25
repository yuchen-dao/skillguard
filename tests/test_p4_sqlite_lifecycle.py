"""Benign regression checks for disk SQLite handle ownership and transactions."""
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from skillguard.engine import ContentAddressedCache, ProgressiveEvaluationPipeline
from skillguard.fts_store import LocalFTSStore, record_from_snapshot_entry
from skillguard.query_planner import build_query_plan


class _Connections:
    """Track actual connection closes, independent of POSIX unlink semantics."""

    def __init__(self):
        self.connections = []
        self._connect = sqlite3.connect

    def connect(self, *args, **kwargs):
        class Tracked(sqlite3.Connection):
            closed = False

            def close(self):
                super().close()
                self.closed = True

        db = self._connect(*args, factory=Tracked, **kwargs)
        self.connections.append(db)
        return db

    def all_closed(self):
        return bool(self.connections) and all(db.closed for db in self.connections)


def _record(name, title):
    return record_from_snapshot_entry(dict(skill_id=name, title=title, skill_md_sha256=name))


class SQLiteLifecycleTests(unittest.TestCase):
    def test_disk_fts_operations_close_connections_and_reopen(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "index.sqlite"
            moved = path.with_name("renamed.sqlite")
            tracker = _Connections()
            with patch("sqlite3.connect", tracker.connect):
                store = LocalFTSStore(path)
                self.assertTrue(tracker.all_closed())
                if store.backend != "fts5":
                    self.skipTest("SQLite FTS5 unavailable")
                rows = [_record("sheet", "excel charts"), _record("book", "reading notes")]
                self.assertEqual(store.rebuild_from_shards(rows), 2)
                self.assertTrue(tracker.all_closed())
                self.assertTrue(store.has_entity_in_corpus("excel"))
                self.assertTrue(tracker.all_closed())
                before = len(tracker.connections)
                hits = store.search(build_query_plan("excel"))
                self.assertEqual([hit.record.skill_id for hit in hits], ["sheet"])
                self.assertEqual(len(tracker.connections) - before, 1)
                self.assertTrue(tracker.all_closed())
                path.rename(moved)
                moved.rename(path)
                store.upsert_discovered(_record("sheet", "excel worksheets"))
                self.assertEqual(store.remove_by_hashes({"book"}), 1)
                self.assertTrue(tracker.all_closed())
                store.close()
                store.close()
                with LocalFTSStore(path) as reopened:
                    self.assertEqual(reopened.count(), 1)
                    self.assertEqual(reopened.search(build_query_plan("excel"))[0].record.title,
                                     "excel worksheets")
                    self.assertTrue(tracker.all_closed())
                path.unlink()
                self.assertFalse(path.exists())

    def test_disk_fts_rolls_back_write_and_closes_on_exception(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "index.sqlite"
            tracker = _Connections()
            with patch("sqlite3.connect", tracker.connect):
                with LocalFTSStore(path) as store:
                    self.assertTrue(tracker.all_closed())
                    if store.backend != "fts5":
                        self.skipTest("SQLite FTS5 unavailable")
                    store.upsert_discovered(_record("sheet", "excel summary"))
                    with patch.object(store, "_insert", side_effect=RuntimeError("fixture write failed")):
                        with self.assertRaises(RuntimeError):
                            store.upsert_discovered(_record("sheet", "excel worksheets"))
                    self.assertTrue(tracker.all_closed())
                    self.assertEqual(store.search(build_query_plan("excel"))[0].record.title,
                                     "excel summary")
                    with patch.object(store, "_hits", side_effect=RuntimeError("fixture read failed")):
                        with self.assertRaises(RuntimeError):
                            store.search(build_query_plan("excel"))
                    self.assertTrue(tracker.all_closed())
                with LocalFTSStore(path) as reopened:
                    self.assertEqual(reopened.search(build_query_plan("excel"))[0].record.title,
                                     "excel summary")
                self.assertTrue(tracker.all_closed())

    def test_memory_fts_remains_available_until_close(self):
        tracker = _Connections()
        with patch("sqlite3.connect", tracker.connect):
            with LocalFTSStore() as store:
                store.upsert_discovered(_record("sheet", "excel summaries"))
                self.assertTrue(store.has_entity_in_corpus("excel"))
                if store.backend == "fts5":
                    self.assertEqual(len(tracker.connections), 1)
                    self.assertFalse(tracker.all_closed())
            self.assertTrue(tracker.all_closed())

    def test_assessment_cache_context_preserves_commit_and_rollback(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "assessment.sqlite"
            tracker = _Connections()
            with patch("sqlite3.connect", tracker.connect):
                with ContentAddressedCache(path) as cache:
                    cache.put("first", {"name": "garden notes"})
                    cache.commit()
                    cache.put("pending", {"name": "meeting notes"})
                self.assertTrue(tracker.all_closed())
                with ContentAddressedCache(path) as cache:
                    self.assertEqual(cache.get("first"), {"name": "garden notes"})
                    self.assertIsNone(cache.get("pending"))
                self.assertTrue(tracker.all_closed())
                with self.assertRaises(RuntimeError):
                    with ProgressiveEvaluationPipeline(cache_path=path):
                        raise RuntimeError("fixture pipeline stopped")
                self.assertTrue(tracker.all_closed())
                path.unlink()

    def test_assessment_cache_constructor_failure_closes_connection(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "invalid.sqlite"
            path.write_bytes(b"not a database\n")
            tracker = _Connections()
            with patch("sqlite3.connect", tracker.connect):
                with self.assertRaises(sqlite3.DatabaseError):
                    ContentAddressedCache(path)
                self.assertTrue(tracker.all_closed())
            path.unlink()


if __name__ == "__main__":
    unittest.main()
