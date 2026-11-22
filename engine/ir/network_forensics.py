#!/usr/bin/env python3
"""Network forensics automation — pcap analysis, file extraction, stats."""
import subprocess
import json
import os
import hashlib
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

class NetworkForensics:
    def __init__(self, evidence_dir: str = "/home/ubunto/evidence/network"):
        self.evidence_dir = Path(evidence_dir)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)

    def analyze_pcap(self, pcap_path: str) -> dict:
        """Full pcap analysis: stats, conversations, extracted files, IOCs."""
        if not os.path.exists(pcap_path):
            return {"error": "pcap not found"}

        results = {
            "pcap_path": pcap_path,
            "sha256": self._sha256(pcap_path),
            "stats": self._tshark_stats(pcap_path),
            "conversations": self._tshark_conversations(pcap_path),
            "dns": self._tshark_dns(pcap_path),
            "http": self._tshark_http(pcap_path),
            "tls": self._tshark_tls(pcap_path),
            "extracted_files": self._extract_files(pcap_path),
            "iocs": self._extract_network_iocs(pcap_path),
        }
        return results

    def _sha256(self, path: str) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def _run_tshark(self, args: list) -> str:
        try:
            out = subprocess.run(
                ["tshark"] + args,
                capture_output=True, text=True, timeout=120
            )
            return out.stdout
        except subprocess.TimeoutExpired:
            return "TIMEOUT"
        except Exception as e:
            return f"ERROR: {e}"

    def _tshark_stats(self, pcap: str) -> str:
        return self._run_tshark(["-r", pcap, "-q", "-z", "io,stat,0"])

    def _tshark_conversations(self, pcap: str) -> str:
        return self._run_tshark(["-r", pcap, "-q", "-z", "conv,tcp"])

    def _tshark_dns(self, pcap: str) -> str:
        return self._run_tshark(["-r", pcap, "-Y", "dns", "-T", "fields",
                                 "-e", "dns.qry.name", "-e", "dns.resp.addr",
                                 "-e", "frame.time"])

    def _tshark_http(self, pcap: str) -> str:
        return self._run_tshark(["-r", pcap, "-Y", "http", "-T", "fields",
                                 "-e", "http.host", "-e", "http.request.uri",
                                 "-e", "http.request.method", "-e", "http.user_agent",
                                 "-e", "frame.time"])

    def _tshark_tls(self, pcap: str) -> str:
        return self._run_tshark(["-r", pcap, "-Y", "tls.handshake", "-T", "fields",
                                 "-e", "tls.handshake.extensions_server_name",
                                 "-e", "tls.handshake.version", "-e", "frame.time"])

    def _extract_files(self, pcap: str) -> list:
        """Extract HTTP/SMB objects from pcap."""
        out_dir = self.evidence_dir / "extracted"
        out_dir.mkdir(exist_ok=True)
        extracted = []

        for proto in ["http", "smb", "smb2"]:
            try:
                subprocess.run([
                    "tshark", "-r", pcap,
                    "--export-objects", f"{proto},{out_dir}"
                ], capture_output=True, timeout=60)
            except Exception:
                pass

        for f in out_dir.iterdir():
            if f.is_file():
                extracted.append({
                    "path": str(f),
                    "sha256": self._sha256(f),
                    "size": f.stat().st_size,
                    "name": f.name
                })
        return extracted

    def _extract_network_iocs(self, pcap: str) -> dict:
        iocs = {"ips": set(), "domains": set(), "urls": set(), "hashes": set()}
        try:
            # IPs
            ips = subprocess.run(
                ["tshark", "-r", pcap, "-T", "fields", "-e", "ip.src", "-e", "ip.dst",
                 "-Y", "ip"], capture_output=True, text=True, timeout=30).stdout
            for line in ips.strip().split("\n"):
                for ip in line.split():
                    if ip and not ip.startswith("192.168.") and not ip.startswith("10.") and not ip.startswith("172."):
                        iocs["ips"].add(ip)

            # Domains
            domains = subprocess.run(
                ["tshark", "-r", pcap, "-Y", "dns", "-T", "fields", "-e", "dns.qry.name"],
                capture_output=True, text=True, timeout=30).stdout
            for d in domains.strip().split("\n"):
                if d: iocs["domains"].add(d)

        except Exception as e:
            logger.warning(f"IOC extraction failed: {e}")

        return {k: sorted(v) for k, v in iocs.items()}


def run_network_forensics(pcap_path: str, out_dir: str = "/home/ubunto/evidence/network") -> dict:
    """Entry point for ir_auto integration."""
    nf = NetworkForensics(out_dir)
    return nf.analyze_pcap(pcap_path)


if __name__ == "__main__":
    import sys
    pcap = sys.argv[1] if len(sys.argv) > 1 else "/tmp/attack.pcap"
    res = run_network_forensics(pcap)
    print(json.dumps(res, indent=2))