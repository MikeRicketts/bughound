import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


freshness = load_module("bughunter_final_freshness", ROOT / "tests/final_freshness.py")


def events(case_id):
    result = []
    for execution in range(4):
        for role in ("app", "canary", "witness", "probe"):
            result.append({
                "Action": "create",
                "id": f"{execution}-{role}",
                "Actor": {"Attributes": {"name": f"bughunter-{case_id}-{role}"}},
            })
    return result


class FinalFreshnessTests(unittest.TestCase):
    def test_records_four_completely_fresh_executions(self):
        records = freshness.fresh_executions(events("idor-a-vulnerable"), "idor-a-vulnerable")
        self.assertEqual(len(records), 4)
        self.assertEqual(len({value for record in records for value in record.values()}), 16)
        self.assertEqual(list(records[0]), ["app", "probe", "witness", "canary"])

    def test_reused_container_id_is_rejected(self):
        data = events("idor-a-vulnerable")
        data[-1]["id"] = data[0]["id"]
        with self.assertRaisesRegex(ValueError, "reused"):
            freshness.fresh_executions(data, "idor-a-vulnerable")

    def test_missing_or_extra_execution_is_rejected(self):
        data = events("idor-a-vulnerable")
        with self.assertRaisesRegex(ValueError, "16"):
            freshness.fresh_executions(data[:-1], "idor-a-vulnerable")
        extra = data + [data[0]]
        with self.assertRaisesRegex(ValueError, "16"):
            freshness.fresh_executions(extra, "idor-a-vulnerable")

    def test_wrong_role_order_is_rejected(self):
        data = events("idor-a-vulnerable")
        data[1], data[2] = data[2], data[1]
        with self.assertRaisesRegex(ValueError, "order"):
            freshness.fresh_executions(data, "idor-a-vulnerable")


if __name__ == "__main__":
    unittest.main()
