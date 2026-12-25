"""P7-A: native Chinese retrieval in the mainline resolver (0 tokens, deterministic)."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from skillguard.engine import ProgressiveEvaluationPipeline, assess_skill
from skillguard.library_manager import SkillLibraryManager
from skillguard.local_route_index import LocalRouteIndex
from skillguard.mcp_server import SkillGuardMCPServer
from skillguard.retriever import select_candidates
try:
    from tests.test_p5_core_calibration import ZH as _ZH_CORE, EN as _EN_CORE
except ImportError:
    from test_p5_core_calibration import ZH as _ZH_CORE, EN as _EN_CORE


ZH_INVOICE = "# 月末采购发票复核规范\n" + _ZH_CORE + "\n"

ZH_ORDER_TABLE = """# 订单字段规范

| 字段 | 类型 | 约束 | 异常处置 |
| --- | --- | --- | --- |
| order_id | string | 唯一非空，长度 12 位 | 重复超过 1 条立即退回 |
| amount_cents | int | 大于 0 且不超过 9999999 | 越界标记人工复核 |
| currency | enum | 限于 CNY, USD, EUR | 非法币种拒绝入账 |
| settled_at | date | 不早于下单日期 | 倒挂延后 24 小时核对 |
| channel | enum | 仅限 alipay, wechat, bank | 未知渠道暂停结算 |

验收标准：全部 5 个字段校验通过且错误率为 0%。
"""

EN_LEDGER = "# Monthly Invoice Ledger Review\n" + _EN_CORE + "\n"

BILINGUAL_DOC = "# 月末发票复核 / Monthly Invoice Review\n" + _ZH_CORE + "\n\n" + _EN_CORE + "\n"


class NativeChineseResolveTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        for m in (
            patch.dict("os.environ", {"SKILLGUARD_EXTRA_DIRS": ""}),
            patch("skillguard.retriever.get_bge_encoder", return_value=None),
            patch("skillguard.online_discovery._probe_github_token", return_value=None),
        ):
            m.start()
            self.addCleanup(m.stop)
        self.mgr = SkillLibraryManager(self.root / "home")
        self.addCleanup(self.mgr.invalidate_cache)
        docs = (
            ("invoice-review", "月末采购发票复核规范", ZH_INVOICE),
            ("order-table", "订单对账字段规范与异常处理", ZH_ORDER_TABLE),
            ("en-ledger", "Monthly invoice ledger review checklist", EN_LEDGER),
            ("bi-invoice", "中英文发票复核与对账规范", BILINGUAL_DOC),
        )
        for name, desc, body in docs:
            folder = self.mgr.library_dir / name
            folder.mkdir(parents=True)
            (folder / "SKILL.md").write_bytes(
                f"---\nname: {name}\ndescription: {desc}\nlicense: MIT\n---\n{body}\n".encode("utf-8")
            )
            rep = assess_skill(folder)
            self.assertEqual(rep["quality_tier"], "B", name)
            self.assertEqual(rep["quality_grade"]["sub_tier"], "B_knowledge", name)

    def test_mainline_resolve_chinese_table_and_sop(self):
        cases = (
            ("订单对账字段规范", "order-table"),
            ("处理订单对账异常", "order-table"),
            ("核对订单金额和币种", "order-table"),
            ("发票复核规范", "invoice-review"),
            ("月末采购发票复核", "invoice-review"),
            ("monthly invoice ledger review", "en-ledger"),
        )
        srv = SkillGuardMCPServer(self.mgr)
        for task, expected in cases:
            with self.subTest(task=task):
                direct = self.mgr.resolve_for_task(task, enable_online_search=False)
                self.assertEqual(direct["status"], "resolved_local", direct)
                self.assertEqual(direct["selected"]["name"], expected)
                self.assertEqual(direct["selected"]["sub_tier"], "B_knowledge")
                resp = srv.handle_message({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {
                        "name": "resolve_skill_for_task",
                        "arguments": {"task": task, "enable_online_search": False},
                    },
                })
                payload = json.loads(resp["result"]["content"][0]["text"])
                self.assertEqual(payload["status"], "resolved_local")
                self.assertEqual(payload["selected"]["name"], expected)

    def test_bilingual_doc_matches_english_task(self):
        res = self.mgr.resolve_for_task("invoice reconciliation", enable_online_search=False)
        self.assertEqual(res["status"], "resolved_local", res)
        self.assertIn(res["selected"]["name"], {"en-ledger", "bi-invoice"})

    def test_negative_chinese_queries_and_sg01_abstain(self):
        for task, hints in (
            ("翻译法语合同", None),
            ("做一份巧克力蛋糕", None),
            ("翻译法语合同", ["pandas"]),
        ):
            with self.subTest(task=task, hints=hints):
                res = self.mgr.resolve_for_task(
                    task, enable_online_search=False, search_hints=hints or []
                )
                self.assertEqual(res["status"], "no_local_match", res)
                self.assertIsNone(res["selected"])
                self.assertFalse(res.get("offline_snapshot_hit"))

    def test_chinese_evidence_with_and_without_dictionary(self):
        lexicon = {
            "处理": ["process"], "异常": ["exception"], "物流": ["logistics"],
            "翻译": ["translate"], "法语": ["French"], "合同": ["contract"],
            "订单": ["order"], "对账": ["reconciliation"], "发票": ["invoice"],
            "复核": ["review"], "金额": ["amount"], "币种": ["currency"],
        }
        cases = {
            "处理": None, "处理物流异常": None, "翻译法语合同": None,
            "订单对账字段规范": "order-table", "处理订单对账异常": "order-table",
            "核对订单金额和币种": "order-table", "发票复核规范": "invoice-review",
            "月末采购发票复核": "invoice-review",
        }
        for mode, mock in (
            ("none", patch("skillguard.retriever.translate_zh_to_english_query", return_value=("", []))),
            ("dictionary", patch("skillguard.bilingual_dict.load_cedict", return_value=lexicon)),
            ("phrases", patch("skillguard.bilingual_dict.load_cedict", return_value={})),
        ):
            with mock:
                for task, expected in cases.items():
                    with self.subTest(mode=mode, task=task):
                        res = self.mgr.resolve_for_task(task, enable_online_search=False)
                        self.assertEqual(res["status"], "resolved_local" if expected else "no_local_match")
                        self.assertEqual((res["selected"] or {}).get("name"), expected)

    def test_index_and_reference_exact_parity(self):
        pipe = ProgressiveEvaluationPipeline(enable_semantic_views=False)
        try:
            catalog = pipe.ingest_catalog(self.mgr.library_dir)
        finally:
            pipe.close()
        queries = (
            "处理", "处理物流异常",
            "订单对账字段规范",
            "处理订单对账异常",
            "核对订单金额和币种",
            "发票复核规范",
            "月末采购发票复核",
            "monthly invoice ledger review",
            "翻译法语合同",
            "做一份巧克力蛋糕",
        )
        expected = {q: select_candidates(catalog, q, enable_neural_bge=False) for q in queries}
        for force in (False, True):
            idx_path = self.root / f"route_{force}.sqlite"
            index = LocalRouteIndex(catalog["packages"], idx_path, force_python_fallback=force)
            try:
                if force:
                    self.assertEqual(index.backend, "python_fallback")
                for q in queries:
                    with self.subTest(force=force, query=q):
                        actual = select_candidates(
                            {**catalog, "_local_route_index": index}, q, enable_neural_bge=False
                        )
                        self.assertEqual(expected[q], actual)
                with closing(sqlite3.connect(":memory:")) as db:
                    try:
                        db.execute("CREATE VIRTUAL TABLE probe USING fts5(terms)")
                        supported = True
                    except sqlite3.OperationalError:
                        supported = False
                if not force and supported:
                    self.assertEqual(index.backend, "fts5")
                    self.assertGreater(index.fts5_queries, 0)
                else:
                    self.assertEqual(index.fts5_queries, 0)
            finally:
                index.close()


if __name__ == "__main__":
    unittest.main()
