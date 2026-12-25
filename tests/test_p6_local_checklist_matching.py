"""Ordinary checklist-shaped local examples through the public MCP resolver."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import os
import unittest

from skillguard.library_manager import SkillLibraryManager
from skillguard.local_search_hints import wants_local_document_checklist
from skillguard.mcp_server import SkillGuardMCPServer


def write_reference(folder, name, topic, heading, checklist):
    folder.mkdir(parents=True, exist_ok=True)
    subject = 'workbook' if 'Excel' in topic else 'report'
    initial = f"""---
name: {name}
description: {topic} for simple office records.
---
 # {topic}
## Usage
Sort each sample row by color. Keep the header bold and copy only the two sample labels.
## Example
~~~python
expected = ["rose", "lime"]
assert expected[0] == "rose"
assert len(expected) == 2
~~~
## {heading}
"""
    lines = [f"Compare the rows with the expected {subject} using a checklist.",
             "Check the header and the two sample labels."]
    (folder / 'SKILL.md').write_bytes((initial + ("\n".join("- " + line for line in lines)
        if checklist else " ".join(lines)) + "\n").encode("utf-8"))


class ChecklistMatchingTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for mocker in (
            patch.dict(os.environ, {"SKILLGUARD_EXTRA_DIRS": ""}),
            patch("skillguard.retriever.get_bge_encoder", return_value=None),
            patch("skillguard.online_discovery._probe_github_token", return_value=None),
        ):
            mocker.start()
            self.addCleanup(mocker.stop)

    def manager(self, topic, *, mounted=True):
        key = topic.split()[0].lower()
        base = self.root / key
        home = base / 'home'
        parent = base if mounted else home / 'library'
        good, overview = (parent / (key + '-alpha'), parent / (key + '-zeta'))
        write_reference(good, good.name, topic, 'Acceptance criteria', True)
        write_reference(overview, overview.name, topic, 'Overview', False)
        mgr = SkillLibraryManager(home, extra_dirs=[good, overview] if mounted else [])
        self.addCleanup(mgr.invalidate_cache)
        return mgr

    @staticmethod
    def resolve(mgr, task, **overrides):
        args = {"task": task, "enable_online_search": False, "limit": 3, **overrides}
        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "resolve_skill_for_task", "arguments": args}}
        with patch.object(mgr.searcher, 'search_and_vet_online', side_effect=AssertionError('unexpected network')) as net:
            reply = SkillGuardMCPServer(mgr).handle_message(msg)
        net.assert_not_called()
        assert not reply['result'].get('isError'), reply
        return json.loads(reply['result']['content'][0]['text'])

    def test_bilingual_intent_and_ordinary_reference_formats(self):
        for topic in ('Excel workbook formatting', 'Word report formatting'):
            mgr = self.manager(topic)
            prefix = topic.split()[0].lower()
            for suffix in (' checklist', ' 核对清单', ' 给我检查清单'):
                with self.subTest(topic=topic, suffix=suffix):
                    task = topic + suffix
                    result = self.resolve(mgr, task)
                    # Explicit host preference has precedence; provides an independent
                    # control with identical shortlist and scores for this same request.
                    control = self.resolve(mgr, task, search_hints=['zeta'])
                    self.assertEqual(result['status'], 'resolved_local')
                    self.assertEqual(result['selected']['name'], prefix + '-alpha')
                    self.assertEqual(control['selected']['name'], prefix + '-zeta')
                    rows = lambda r: {x['name']: x for x in [r['selected'], *r['alternatives']]}
                    self.assertEqual(rows(result), rows(control))
                    self.assertEqual(result['decision'], control['decision'])
                    self.assertEqual({x['quality_tier'] for x in rows(result).values()}, {'B'})
                    self.assertFalse(result['online_searched'])

    def test_task_without_checklist_or_with_negation_keeps_order(self):
        mgr = self.manager('Excel workbook formatting')
        for task in ('Excel workbook formatting', 'Excel workbook formatting 不用检查清单'):
            with self.subTest(task=task):
                result = self.resolve(mgr, task)
                self.assertEqual(result['selected']['name'], 'excel-zeta')

    def test_offline_only_no_candidate_set_expansion(self):
        mgr = self.manager('Excel workbook formatting')
        task = 'Excel workbook formatting checklist'
        online_enabled = self.resolve(mgr, task, enable_online_search=True)
        self.assertEqual(online_enabled['selected']['name'], 'excel-zeta')
        # The existing retriever intentionally returns at least two when there
        # are two eligible matches even with limit=1; preference never changes
        # that independent shortlisted set. A specific query has one match.
        limited = self.resolve(mgr, task, limit=1)
        limited_control = self.resolve(mgr, task, limit=1, search_hints=['zeta'])
        rows = lambda r: {x['name']: x for x in [r['selected'], *r['alternatives']]}
        self.assertEqual(rows(limited), rows(limited_control))
        one_candidate = self.resolve(mgr, 'Excel workbook formatting acceptance checklist')
        self.assertEqual(one_candidate['selected']['name'], 'excel-alpha')
        self.assertEqual(one_candidate['alternatives'], [])
        unrelated = self.resolve(mgr, 'watercolor landscape checklist')
        self.assertIsNone(unrelated['selected'])

    def test_managed_library_not_changed_by_format_preference(self):
        mgr = self.manager('Excel workbook formatting', mounted=False)
        task = 'Excel workbook formatting checklist'
        offline = self.resolve(mgr, task)
        normal = self.resolve(mgr, task, enable_online_search=True)
        self.assertEqual(offline['selected']['name'], normal['selected']['name'])
        self.assertEqual(offline['alternatives'], normal['alternatives'])

    def test_intent_does_not_guess_format(self):
        for ordinary in ('Excel workbook formatting', 'Excel review', '检查 Excel',
                         '不用验收清单', 'without a checklist', 'no checklist'):
            self.assertFalse(wants_local_document_checklist(ordinary), ordinary)
        for explicit in ('Excel checklist', 'Word check list', 'Excel 检查清单', 'Excel 核对清单'):
            self.assertTrue(wants_local_document_checklist(explicit), explicit)


if __name__ == '__main__':
    unittest.main()
