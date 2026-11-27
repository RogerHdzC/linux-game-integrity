"""All fixture reports and collector events in this suite are synthetic."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "target/ebpf"
spec = importlib.util.spec_from_file_location("analyze", Path(__file__).resolve().parents[1] / "analyze.py")
analyze = importlib.util.module_from_spec(spec)
spec.loader.exec_module(analyze)


class OfflineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="lgi-synthetic-")
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "synthetic.jsonl"
        self.summary = dict(version=1, type="summary", mode="observe", stimulus="synthetic",
                            workloadCount=1, intervalUs=0, expected=1, attempted=1, submitted=1,
                            reservationFailed=0, consumed=1, workloadCompleted=True,
                            collectionComplete=True, detached=True, workloadElapsedNs=100,
                            collectorMaxRssKiB=1024, collectorCpuUs=1, workloadCpuUs=1)
        self.event = dict(version=1, type="event", kind="getpid", monotonicNs=1, sequence=1)

    def write(self, rows, path=None):
        path = path or self.path
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return path

    def test_c_bounds_and_reconciliation(self):
        subprocess.run([OUT / "core-test"], check=True, timeout=5)

    def test_build_artifacts_match_private_manifest(self):
        manifest = json.loads((OUT / "manifest.json").read_text())
        self.assertEqual(OUT.stat().st_mode & 0o777, 0o700)
        self.assertEqual((OUT / "manifest.json").stat().st_mode & 0o777, 0o600)
        for name, expected in manifest["artifacts"].items():
            self.assertEqual(hashlib.sha256((OUT / name).read_bytes()).hexdigest(), expected)

    def test_actual_collector_rejects_corruption_duplicates_and_output_failure(self):
        for mode in ("duplicate", "badsize", "output-failure", "blocked-output"):
            with self.subTest(mode=mode):
                subprocess.run([OUT / "stream-test", mode], check=True,
                               stdout=subprocess.DEVNULL, timeout=5)

    def test_workload_runs_direct_syscalls(self):
        result = subprocess.run([OUT / "lgi-workload", "1000", "0"],
                                check=True, capture_output=True, text=True, timeout=5)
        row = json.loads(result.stdout)
        self.assertEqual(row["stimulus"], "synthetic")
        self.assertEqual(row["completed"], 1000)
        self.assertGreater(row["elapsedNs"], 0)

    def test_workload_and_runner_reject_bad_arguments(self):
        for value in ("0", "-1", "1000001", "18446744073709551616", "1x"):
            self.assertEqual(subprocess.run([OUT / "lgi-workload", value, "0"],
                                           capture_output=True, timeout=5).returncode, 2)
        self.assertEqual(subprocess.run([OUT / "lgi-runner"],
                                       capture_output=True, timeout=5).returncode, 2)

    def test_runner_never_elevates(self):
        import os
        self.assertNotEqual(os.geteuid(), 0, "Run offline tests as an ordinary user")
        result = subprocess.run([OUT / "lgi-runner", "/sys/fs/cgroup/lgi-ebpf-offline",
                                 "1", "0", "1000", "1000", "observe"],
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("explicitly invoke", result.stderr)

    def test_valid_complete_and_honest_loss_reports(self):
        self.write([self.event, self.summary])
        self.assertTrue(analyze.read_report(self.path)["collectionComplete"])
        self.summary.update(submitted=0, consumed=0, reservationFailed=1, collectionComplete=False)
        self.write([self.summary])
        self.assertFalse(analyze.read_report(self.path)["collectionComplete"])

    def test_false_acceptance_claims_fail(self):
        for field, value in (("attempted", 0), ("consumed", 0), ("detached", False),
                             ("workloadCompleted", False), ("reservationFailed", 1),
                             ("workloadElapsedNs", 0), ("workloadCount", 2),
                             ("version", True), ("consumed", True), ("accepted", True)):
            row = {**self.summary, field: value}
            with self.subTest(field=field):
                self.write([self.event, row])
                with self.assertRaises(ValueError):
                    analyze.read_report(self.path)

    def test_truncated_duplicate_and_oversized_records_fail(self):
        cases = ["", json.dumps(self.event) + "\n", json.dumps(self.summary),
                 '{"version":1,"version":1}\n', "x" * 2049 + "\n"]
        for text in cases:
            self.path.write_text(text)
            with self.assertRaises(ValueError):
                analyze.read_report(self.path)
        for rows in ([self.event, self.event, self.summary],
                     [self.event, self.summary, self.event]):
            self.write(rows)
            with self.assertRaises(ValueError):
                analyze.read_report(self.path)

    def test_outside_and_baseline_are_distinct(self):
        self.summary.update(mode="outside", expected=0, attempted=0, submitted=0, consumed=0)
        self.write([self.summary])
        self.assertTrue(analyze.read_report(self.path)["collectionComplete"])
        self.summary.update(mode="baseline", expected=1, collectionComplete=False)
        self.write([self.summary])
        self.assertFalse(analyze.read_report(self.path)["collectionComplete"])

    def test_performance_requires_ten_matching_pairs_and_reports_failures(self):
        paths = []
        for i in range(10):
            baseline = {**self.summary, "mode": "baseline", "attempted": 0, "submitted": 0,
                        "consumed": 0, "collectionComplete": False}
            observed = copy.copy(self.summary)
            paths.extend([self.write([baseline], Path(self.temp.name) / f"synthetic-baseline-{i}"),
                          self.write([self.event, observed], Path(self.temp.name) / f"synthetic-observe-{i}")])
        self.assertTrue(analyze.compare(paths)["provisionalGatePassed"])
        observed["workloadElapsedNs"] = 200
        for path in paths[1::2]:
            self.write([self.event, observed], path)
        self.assertFalse(analyze.compare(paths)["provisionalGatePassed"])
        with self.assertRaises(ValueError):
            analyze.compare(paths[:-1])
        observed["intervalUs"] = 1
        self.write([self.event, observed], paths[1])
        with self.assertRaises(ValueError):
            analyze.compare(paths)


if __name__ == "__main__":
    unittest.main()
