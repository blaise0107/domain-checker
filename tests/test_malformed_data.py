import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.core.knowledge import Knowledge  # noqa: E402
from src.core.report import add_history, load_history  # noqa: E402
from src.core.decision import Verdict  # noqa: E402


class MalformedDataTests(unittest.TestCase):
    def test_knowledge_malformed_json_does_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "domains.json").write_text("[1, 2, 3]", encoding="utf-8")
            (base / "pitfalls.json").write_text(
                json.dumps({"items": {"not": "a list"}}), encoding="utf-8")
            knowledge = Knowledge(data_dir=base)
            self.assertEqual(knowledge.entries, [])
            self.assertEqual(knowledge.pitfalls, [])

    def test_knowledge_non_dict_items_filtered(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "domains.json").write_text(
                json.dumps({"entries": [42, "x", {"domain": "example.com", "level": "OK"}]}),
                encoding="utf-8")
            (base / "pitfalls.json").write_text(
                json.dumps({"items": [None, {"id": "p1", "levels": 7}]}),
                encoding="utf-8")
            knowledge = Knowledge(data_dir=base)
            self.assertEqual([e.domain for e in knowledge.entries], ["example.com"])
            self.assertEqual(len(knowledge.pitfalls), 1)

    def test_history_filters_non_dict_items(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            path.write_text(
                json.dumps([{"domain": "a.example"}, 42, "x", None, {"domain": "b.example"}]),
                encoding="utf-8")
            with patch("src.core.report.history_path", return_value=path):
                items = load_history()
                self.assertEqual([x["domain"] for x in items], ["a.example", "b.example"])
                verdict = Verdict(domain="a.example", candidates=["a.example"], level="OK",
                                  title="t", summary="s", confidence="высокая")
                add_history(verdict, "# report")
                items = load_history()
                self.assertEqual(items[0]["domain"], "a.example")
                self.assertEqual(len(items), 2)


if __name__ == "__main__":
    unittest.main()
