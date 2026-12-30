#!/usr/bin/env python3
"""End-to-end tests for CVE-2026-142748 on the vulnerable and patched lab.

Starts both containers with ``docker compose up -d``, builds the Go PoC, then
asserts:

  vuln    (mock ASP.NET runtime evaluates the injected VB) -> check
          VULNERABLE with a carrier + machine name, exploit EXPLOITED,
          -cmd returns command output
  patched (fixed runtime answers 404)                      -> NOT_VULNERABLE

Run:
  python -m unittest tests.test_versions -v
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VULN_HOST, VULN_PORT = "127.0.0.1", 18090
PATCHED_HOST, PATCHED_PORT = "127.0.0.1", 18091
VULN_ADDR = f"{VULN_HOST}:{VULN_PORT}"
PATCHED_ADDR = f"{PATCHED_HOST}:{PATCHED_PORT}"


def run(cmd: list[str], *, cwd: Path = ROOT, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def wait_tcp(host: str, port: int, timeout: float = 180.0) -> None:
    deadline = time.time() + timeout
    last_error: Exception | None = None
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=3):
                return
        except OSError as exc:
            last_error = exc
            time.sleep(1)
    raise RuntimeError(f"{host}:{port} did not become ready within {timeout}s: {last_error}")


def parse_report(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line or line.startswith(" "):
            continue
        k, v = line.split(":", 1)
        out[k.strip()] = v.strip()
    return out


class TestCVE2026142748Versions(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("docker") is None:
            raise unittest.SkipTest("docker is not installed")
        if shutil.which("go") is None:
            raise unittest.SkipTest("go toolchain is not installed")

        started = run(["docker", "compose", "up", "-d", "--build"], timeout=600)
        if started.returncode != 0:
            raise RuntimeError(f"docker compose up failed:\n{started.stdout}\n{started.stderr}")

        wait_tcp(VULN_HOST, VULN_PORT)
        wait_tcp(PATCHED_HOST, PATCHED_PORT)

        cls.tmp = Path(tempfile.mkdtemp(prefix="nemesiis-test-"))
        cls.bin = cls.tmp / ("NemesIIS.exe" if os.name == "nt" else "NemesIIS")
        built = run(["go", "build", "-o", str(cls.bin), "."], timeout=300)
        if built.returncode != 0:
            raise RuntimeError(f"go build failed:\n{built.stdout}\n{built.stderr}")

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(getattr(cls, "tmp", ""), ignore_errors=True)

    def poc(self, *args: str) -> tuple[str, dict[str, str], str]:
        report = self.tmp / "result.txt"
        report.unlink(missing_ok=True)
        result = run([str(self.bin), *args, "-no-color", "-o", str(report)], timeout=120)
        text = report.read_text(encoding="utf-8", errors="replace") if report.exists() else result.stdout
        return text, parse_report(text), result.stdout + result.stderr

    # --- vulnerable lab ------------------------------------------------

    def test_01_vuln_check(self) -> None:
        _, rep, raw = self.poc("check", "-t", VULN_ADDR)
        self.assertEqual(rep.get("status"), "VULNERABLE", raw)
        self.assertEqual(rep.get("machine"), "LAB-IIS")
        self.assertIn("aspnet_webadmin", rep.get("carrier", ""))
        self.assertEqual(rep.get("server"), "Microsoft-IIS/10.0")

    def test_02_vuln_exploit_cmd(self) -> None:
        text, rep, raw = self.poc("exploit", "-t", VULN_ADDR, "-cmd", "id; hostname")
        self.assertEqual(rep.get("status"), "EXPLOITED", raw)
        self.assertEqual(rep.get("command"), "id; hostname")
        self.assertIn("uid=0(root)", text, raw)

    def test_03_vuln_variant_fq(self) -> None:
        _, rep, raw = self.poc("check", "-t", VULN_ADDR, "-variant", "fq")
        self.assertEqual(rep.get("status"), "VULNERABLE", raw)
        self.assertEqual(rep.get("variant"), "fq")

    # --- patched lab ---------------------------------------------------

    def test_04_patched_check(self) -> None:
        _, rep, raw = self.poc("check", "-t", PATCHED_ADDR)
        self.assertEqual(rep.get("status"), "NOT_VULNERABLE", raw)

    def test_05_patched_exploit(self) -> None:
        _, rep, raw = self.poc("exploit", "-t", PATCHED_ADDR, "-cmd", "id")
        self.assertEqual(rep.get("status"), "NOT_VULNERABLE", raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
