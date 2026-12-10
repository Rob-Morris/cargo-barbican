"""Exercise evaluator selection and aggregate failure without external tools."""
from contextlib import redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("matrix", SCRIPTS / "verify-native-rust-matrix.py")
matrix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matrix)


class NativeMatrixTest(unittest.TestCase):
    def test_partition(self):
        for size in (2, 5, 6, 7):
            rows = [{"release": str(n)} for n in range(size)]
            releases = [row["release"] for row in rows]
            self.assertEqual(matrix.select_releases(rows, None), releases)
            self.assertEqual(matrix.select_releases(rows, 1), releases[::2])
            self.assertEqual(matrix.select_releases(rows, 2), releases[1::2])
        for rows, shard in [([], None), ([{"release": "a"}] * 2, 1), ([{"release": "a"}], 2)]:
            with self.assertRaises(SystemExit):
                matrix.select_releases(rows, shard)

    def test_route_and_provision_failures(self):
        table = ["1.95.0", "1.96.1", "1.97.1", "1.98.1", "1.99.1"]
        releases = ["1.95.0", "1.97.1", "1.99.1"]
        prefixes, routes = {}, []

        def run(command, **opts):
            status, output = 0, ""
            if command[0] == "cargo":
                output = json.dumps(dict(reason="compiler-artifact", executable="/checker",
                                         target=dict(name="cargo-barbican", kind=["bin"])))
            elif command[1] == "scripts/provision-native-rust-evaluator.sh":
                release, prefix = command[2:]
                prefixes[release] = prefix
                output = str(prefix / "bin")
                status = int(release == releases[0])
            elif command[1] != "scripts/check_vendored_source.sh":
                env = opts["env"]
                release = env["BARBICAN_TEST_EVALUATOR_RELEASE"]
                self.assertEqual(Path(env["BARBICAN_TEST_EVALUATOR_BIN"]), prefixes[release] / "bin")
                route = next(str(arg) for arg in command if str(arg).startswith("scripts/"))
                routes.append((release, Path(route).name))
                status = int(release == releases[1] and "inventory" in route)
            return subprocess.CompletedProcess(command, status, stdout=output)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rows = root / "crates/cargo-barbican/src/native_rust_evaluators.json"
            rows.parent.mkdir(parents=True)
            rows.write_text(json.dumps([{"release": release} for release in table]), encoding="utf-8")
            summary = root / "summary"
            with patch.object(sys, "argv", ["matrix", "--shard", "1"]), \
                    patch.object(matrix, "ROOT", root), \
                    patch.object(matrix.platform, "system", return_value="Linux"), \
                    patch.object(matrix.platform, "machine", return_value="x86_64"), \
                    patch.object(matrix.subprocess, "run", run), \
                    patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(summary)), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(SystemExit, "native evaluator qualification failed"):
                    matrix.main()
            lines = summary.read_text().splitlines()
        self.assertEqual(list(prefixes), releases)
        self.assertEqual(routes, [(r, route) for r in releases[1:] for route in
                                  ("verify-inventory-probe.py", "verify-native-comparison.py", "verify-cargo-tools.sh")])
        self.assertEqual(sum("FAIL" in line for line in lines), 2)
        self.assertEqual(len(lines), len(routes) + 1)
        self.assertEqual(len({p.parents[2] for p in prefixes.values()}), len(releases))
        self.assertTrue(all(not p.exists() for p in prefixes.values()))


if __name__ == "__main__":
    unittest.main()
