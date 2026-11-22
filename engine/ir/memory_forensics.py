#!/usr/bin/env python3
"""Memory forensics automation — Volatility, WinPMEM, memory dump acquisition."""
import subprocess
import json
import os
import hashlib
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

class MemoryForensics:
    def __init__(self, evidence_dir: str = "/home/ubunto/evidence/memory"):
        self.evidence_dir = Path(evidence_dir)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)

    def acquire_memory(self, target: str, user: str = "administrator",
                       winrm_port: int = 5985, auth: str = "kerberos") -> str:
        """Acquire memory dump from Windows target via WinPMEM via WinRM."""
        dump_path = self.evidence_dir / f"mem-{target}.raw"
        # Use WinPMEM via WinRM (requires WinRM configured on target)
        # This is a simplified version - real deployment needs WinRM configured
        cmd = [
            "winrm", "invoke", "Invoke-Expression",
            "-r", f"http://{target}:{winrm_port}/wsman",
            "-u", user, "-p", os.environ.get("WINRM_PASS", ""),
            "-command", f"C:\\Tools\\winpmem_mini_x64_rc3.exe {dump_path}"
        ]
        try:
            subprocess.run(cmd, check=True, timeout=300, capture_output=True)
            return str(dump_path)
        except subprocess.CalledProcessError as e:
            logger.error(f"Memory acquisition failed: {e}")
            return ""

    def acquire_memory_local(self, output_path: str = None) -> str:
        """Acquire memory on local Linux (requires root)."""
        if output_path is None:
            output_path = self.evidence_dir / "mem-local.raw"
        try:
            # Use LiME or similar - requires kernel module
            # Fallback: /proc/kcore (requires root)
            subprocess.run(["cp", "/proc/kcore", str(output_path)], check=True, timeout=60)
            return str(output_path)
        except Exception as e:
            logger.error(f"Local memory acquisition failed: {e}")
            return ""

    def analyze_memory(self, dump_path: str, profile: str = "auto") -> dict:
        """Run Volatility plugins on memory dump."""
        if not os.path.exists(dump_path):
            return {"error": "dump not found"}

        results = {
            "dump_path": dump_path,
            "sha256": self._sha256(dump_path),
            "plugins": {}
        }

        plugins = [
            ("pslist", "windows.pslist"),
            ("pstree", "windows.pstree"),
            ("psscan", "windows.psscan"),
            ("malfind", "windows.malfind"),
            ("netscan", "windows.netscan"),
            ("dlllist", "windows.dlllist"),
            ("handles", "windows.handles"),
            ("cmdline", "windows.cmdline"),
            ("getsids", "windows.getsids"),
            ("modules", "windows.modules"),
            ("svcscan", "windows.svcscan"),
            ("registry.hivelist", "windows.registry.hivelist"),
            ("registry.printkey", "windows.registry.printkey"),
            ("envars", "windows.envars"),
            ("verinfo", "windows.verinfo"),
        ]

        for name, plugin in plugins:
            try:
                out = subprocess.run(
                    ["vol", "-f", dump_path, plugin],
                    capture_output=True, text=True, timeout=180
                )
                results["plugins"][name] = {
                    "stdout": out.stdout[-10000:],
                    "stderr": out.stderr[-2000:],
                    "rc": out.returncode
                }
            except subprocess.TimeoutExpired:
                results["plugins"][name] = {"error": "timeout"}
            except Exception as e:
                results["plugins"][name] = {"error": str(e)}

        return results

    def extract_malfind_processes(self, dump_path: str) -> list:
        """Extract suspicious processes from malfind output."""
        try:
            out = subprocess.run(
                ["vol", "-f", dump_path, "windows.malfind"],
                capture_output=True, text=True, timeout=180
            )
            # Parse malfind output for suspicious regions
            # Returns list of dicts with pid, address, protection, etc.
            return self._parse_malfind(out.stdout)
        except Exception as e:
            logger.error(f"Malfind extraction failed: {e}")
            return []

    def _parse_malfind(self, output: str) -> list:
        # Simplified parser for vol3 malfind output
        findings = []
        # Real implementation would parse vol3's structured output
        return findings

    def _sha256(self, path: str) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def full_analysis(self, dump_path: str = None, target: str = None) -> dict:
        """Full memory forensics workflow."""
        if dump_path is None and target is None:
            return {"error": "need dump_path or target"}

        if dump_path is None:
            dump_path = self.acquire_memory(target)
            if not dump_path:
                return {"error": "acquisition failed"}

        return self.analyze_memory(dump_path)


def run_memory_forensics(dump_path: str = None, target: str = None,
                         out_dir: str = "/home/ubunto/evidence/memory") -> dict:
    mf = MemoryForensics(out_dir)
    return mf.full_analysis(dump_path=dump_path, target=target)


if __name__ == "__main__":
    import sys
    dump = sys.argv[1] if len(sys.argv) > 1 else None
    target = sys.argv[2] if len(sys.argv) > 2 else None
    res = run_memory_forensics(dump, target)
    print(json.dumps(res, indent=2))