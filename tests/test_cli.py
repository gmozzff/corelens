from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import make_elf64_core


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def test_json_cli_output(self):
        with tempfile.TemporaryDirectory() as directory:
            core_path = Path(directory) / "test.core"
            core_path.write_bytes(make_elf64_core())
            environment = os.environ.copy()
            environment["PYTHONPATH"] = str(PROJECT_ROOT / "src")
            result = subprocess.run(
                [sys.executable, "-m", "corelens", str(core_path), "--json"],
                cwd=PROJECT_ROOT,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["elf_class"], "ELF64")
        self.assertEqual(report["file_mappings"][0]["path"], "/tmp/demo")

    def test_cli_reports_input_error_with_nonzero_status(self):
        with tempfile.TemporaryDirectory() as directory:
            bad_path = Path(directory) / "bad.core"
            bad_path.write_bytes(b"bad")
            environment = os.environ.copy()
            environment["PYTHONPATH"] = str(PROJECT_ROOT / "src")
            result = subprocess.run(
                [sys.executable, "-m", "corelens", str(bad_path)],
                cwd=PROJECT_ROOT,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )

        self.assertEqual(result.returncode, 2)
        self.assertIn("corelens: error:", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_output_file_is_written_and_input_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            core_path = Path(directory) / "test.core"
            output_path = Path(directory) / "report.json"
            original_core = make_elf64_core()
            core_path.write_bytes(original_core)
            environment = os.environ.copy()
            environment["PYTHONPATH"] = str(PROJECT_ROOT / "src")
            result = subprocess.run(
                [sys.executable, "-m", "corelens", str(core_path), "--json", "-o", str(output_path)],
                cwd=PROJECT_ROOT,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )
            overwrite_result = subprocess.run(
                [sys.executable, "-m", "corelens", str(core_path), "-o", str(core_path)],
                cwd=PROJECT_ROOT,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(output_path.read_text(encoding="utf-8"))["elf_class"], "ELF64")
            self.assertEqual(overwrite_result.returncode, 2)
            self.assertIn("refusing to overwrite", overwrite_result.stderr)
            self.assertEqual(core_path.read_bytes(), original_core)


if __name__ == "__main__":
    unittest.main()
