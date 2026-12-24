import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


draft_budget = load_module("bughunter_draft_budget", ROOT / "hunter/draft_budget.py")


class DraftBudgetTests(unittest.TestCase):
    def test_fifteen_per_hypothesis_and_restart_persistence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "budget.json"
            budget = draft_budget.DraftBudget(path)
            for expected in range(1, 16):
                usage = budget.consume("h-one")
                self.assertEqual(usage, {"hypothesis": expected, "hunt": expected})
            with self.assertRaisesRegex(draft_budget.DraftLimitError, "HYPOTHESIS_DRAFT_LIMIT"):
                budget.consume("h-one")
            original_hunt_id = json.loads(path.read_text(encoding="utf-8"))["hunt_id"]
            reloaded = draft_budget.DraftBudget(path)
            with self.assertRaisesRegex(draft_budget.DraftLimitError, "HYPOTHESIS_DRAFT_LIMIT"):
                reloaded.consume("h-one")
            usage = reloaded.consume("h-two")
            self.assertEqual(usage, {"hypothesis": 1, "hunt": 16})
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["hunt_id"], original_hunt_id)

    def test_forty_per_hunt_cannot_be_reset_by_renaming(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "budget.json"
            budget = draft_budget.DraftBudget(path)
            for index in range(40):
                usage = budget.consume(f"h-{index // 10}")
                self.assertEqual(usage["hunt"], index + 1)
            with self.assertRaisesRegex(draft_budget.DraftLimitError, "HUNT_DRAFT_LIMIT"):
                budget.consume("renamed-hypothesis")
            reloaded = draft_budget.DraftBudget(path)
            with self.assertRaisesRegex(draft_budget.DraftLimitError, "HUNT_DRAFT_LIMIT"):
                reloaded.consume("another-new-name")

    def test_corrupt_state_fails_closed_instead_of_resetting(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "budget.json"
            path.write_text("not json", encoding="utf-8")
            with self.assertRaises(draft_budget.BudgetStateError):
                draft_budget.DraftBudget(path)
            self.assertEqual(path.read_text(encoding="utf-8"), "not json")

    def test_bad_hypothesis_id_does_not_consume_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            budget = draft_budget.DraftBudget(Path(directory) / "budget.json")
            for value in ("", "../escape", "spaces are invalid", "x" * 65, 1, None):
                with self.subTest(value=value):
                    with self.assertRaises(ValueError):
                        budget.consume(value)
            self.assertEqual(budget.consume("valid-h")["hunt"], 1)


if __name__ == "__main__":
    unittest.main()
