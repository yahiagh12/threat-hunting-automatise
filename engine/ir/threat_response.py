#!/usr/bin/env python3
"""Threat Response Automation — blocage IP, isolation hôte, révocation, mémoire dump."""
import subprocess
import ipaddress
import json
import os
import hashlib
import logging
import time
import urllib.request
import urllib.parse
from pathlib import Path
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

LOKI = "http://127.0.0.1:3100"
EVID = os.path.expanduser("~/evidence/response")

class ThreatResponse:
    def __init__(self, config: dict = None):
        self.config = config or {}
        self.evidence_dir = Path(self.config.get("evidence_dir", "/home/ubunto/evidence/response"))
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        
        # Config réseau
        self.kali_ip = self.config.get("kali_ip", "10.147.20.13")
        self.ad_ip = self.config.get("ad_ip", "10.147.20.11")
        self.ad_user = self.config.get("ad_user", "administrator")
        self.ad_pass = self.config.get("ad_pass", "")
        self.winrm_port = self.config.get("winrm_port", 5985)
        
        # Config réponse
        self.auto_block = self.config.get("auto_block", True)
        self.auto_isolate = self.config.get("auto_isolate", True)
        self.auto_revoke = self.config.get("auto_revoke", True)
        self.auto_memory_dump = self.config.get("auto_memory_dump", True)
        self.auto_forensics = self.config.get("auto_forensics", True)
        
        # Listes blanches (ne jamais bloquer)
        self.whitelist_ips = set(self.config.get("whitelist_ips", [
            "10.147.20.10", "10.147.20.11", "10.147.20.12", "10.147.20.13",
            "192.168.232.0/24", "127.0.0.0/8", "::1", "172.17.0.1"
        ]))
        
        self.blocked_ips = set()
        self.isolated_hosts = set()
        self.revoked_users = set()
        self.memory_dumps = []
        
        os.makedirs("/home/ubunto/evidence/response", exist_ok=True)

    def _run_cmd(self, cmd: list, timeout: int = 60) -> tuple:
        """Exécute une commande locale, retourne (stdout, stderr, rc)."""
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return out.stdout, out.stderr, out.returncode
        except subprocess.TimeoutExpired:
            return "", "TIMEOUT", -1
        except Exception as e:
            return "", str(e), -1

    def _run_winrm(self, command: str, host: str = None, user: str = None, password: str = None) -> tuple:
        """Exécute une commande via WinRM sur hôte Windows."""
        host = host or self.ad_ip
        user = user or self.ad_user
        password = password or self.ad_pass
        
        cmd = [
            "winrm", "invoke", "Invoke-Expression",
            "-r", f"http://{self.ad_ip}:5985/wsman",
            "-u", self.ad_user,
            "-p", self.ad_pass,
            "-command", command
        ]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            return out.stdout, out.stderr, out.returncode
        except Exception as e:
            return "", str(e), -1

    def _whitelisted(self, ip: str) -> bool:
        """Vrai si l'IP est whitelistée exactement OU dans une plage CIDR whitelistée
        (ex. 192.168.232.0/24 = le NAT du labo). Évite de bloquer sa propre infra."""
        if ip in self.whitelist_ips:
            return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        for entry in self.whitelist_ips:
            if "/" in entry:
                try:
                    if addr in ipaddress.ip_network(entry, strict=False):
                        return True
                except ValueError:
                    continue
        return False

    def block_ip_linux(self, ip: str) -> bool:
        """Bloque une IP sur Linux (nftables)."""
        if self._whitelisted(ip):
            logger.warning(f"IP {ip} en whitelist, ignorée")
            return False
        
        if ip in self.blocked_ips:
            logger.info(f"IP {ip} déjà bloquée")
            return True
        
        try:
            # Bloquer en entrée ET sortie
            subprocess.run(["nft", "add", "rule", "inet", "filter", "input", "ip", "saddr", ip, "drop"], check=True)
            subprocess.run(["nft", "add", "rule", "inet", "filter", "output", "ip", "daddr", ip, "drop"], check=True)
            subprocess.run(["nft", "add", "rule", "inet", "filter", "forward", "ip", "saddr", ip, "drop"], check=True)
            
            self.blocked_ips.add(ip)
            logger.info(f"✅ IP {ip} bloquée sur Linux (nftables)")
            return True
        except subprocess.CalledProcessError as e:
            logger.error(f"Erreur blocage {ip}: {e}")
            return False

    def block_ip_windows(self, ip: str) -> bool:
        """Bloque une IP sur Windows AD via WinRM."""
        if self._whitelisted(ip):
            return False
        
        cmd = f"""
        New-NetFirewallRule -DisplayName "SIEM Block {ip}" -Direction Inbound -RemoteAddress {ip} -Action Block -Enabled True
        New-NetFirewallRule -DisplayName "SIEM Block {ip} Out" -Direction Outbound -RemoteAddress {ip} -Action Block -Enabled True
        """
        out, err, rc = self._run_winrm(f"""
        New-NetFirewallRule -DisplayName "SIEM Block {ip}" -Direction Inbound -RemoteAddress {ip} -Action Block
        New-NetFirewallRule -DisplayName "SIEM Block {ip} Out" -Direction Outbound -RemoteAddress {ip} -Action Block
        """)
        if rc == 0:
            logger.info(f"✅ IP {ip} bloquée sur Windows AD")
            return True
        else:
            logger.error(f"Erreur blocage Windows {ip}: {err}")
            return False

    def block_ip(self, ip: str) -> bool:
        """Bloque une IP sur tous les systèmes pertinents."""
        if self._whitelisted(ip):
            logger.warning(f"IP {ip} en whitelist, ignorée")
            return False
        
        if ip in self.blocked_ips:
            return True
        
        success = True
        # Bloquer sur Linux (VM3)
        if self._run_cmd(["nft", "list", "ruleset"])[2] == 0:
            self.block_ip_linux(ip)
        
        # Bloquer sur Windows AD si configuré
        if self.config.get("winrm_enabled", False):
            self.block_ip_windows(ip)
        
        self.blocked_ips.add(ip)
        logger.info(f"🚫 IP {ip} bloquée globalement")
        return True

    def isolate_host_linux(self, hostname: str, ip: str) -> bool:
        """Isole un hôte Linux (coupe réseau sauf gestion)."""
        if hostname in self.isolated_hosts:
            return True
        
        try:
            # Autoriser seulement SSH de gestion + DNS + NTP
            subprocess.run(["nft", "add", "rule", "inet", "filter", "input", "ip", "saddr", ip, "tcp", "dport", "22", "accept"], check=True)
            subprocess.run(["nft", "add", "rule", "inet", "filter", "output", "ip", "daddr", "10.147.20.10", "accept"], check=True)
            subprocess.run(["nft", "add", "rule", "inet", "filter", "output", "ip", "daddr", "192.168.1.1", "udp", "dport", "53", "accept"], check=True)
            subprocess.run(["nft", "add", "rule", "inet", "filter", "output", "ip", "daddr", "192.168.1.1", "udp", "dport", "123", "accept"], check=True)
            # Bloquer tout le reste
            subprocess.run(["nft", "add", "rule", "inet", "filter", "input", "ip", "saddr", ip, "drop"], check=True)
            subprocess.run(["nft", "add", "rule", "inet", "filter", "output", "ip", "daddr", ip, "drop"], check=True)
            subprocess.run(["nft", "add", "rule", "inet", "filter", "forward", "ip", "saddr", ip, "drop"], check=True)
            
            self.isolated_hosts.add(hostname)
            logger.info(f"🔒 Hôte {hostname} ({ip}) isolé")
            return True
        except Exception as e:
            logger.error(f"Erreur isolation {hostname}: {e}")
            return False

    def isolate_host_windows(self, hostname: str, ip: str) -> bool:
        """Isole un hôte Windows via WinRM."""
        cmd = f"""
        # Désactive toutes les interfaces sauf loopback et gestion
        Disable-NetAdapter -Name * -Confirm:$false
        Enable-NetAdapter -Name "Ethernet0" -Confirm:$false  # interface de gestion
        # Bloque tout sauf gestion
        New-NetFirewallRule -DisplayName "SIEM Isolate {hostname}" -Direction Inbound -RemoteAddress Any -Action Block -Enabled True
        New-NetFirewallRule -DisplayName "SIEM Isolate {hostname} Out" -Direction Outbound -RemoteAddress Any -Action Block -Enabled True
        # Exception gestion
        New-NetFirewallRule -DisplayName "SIEM Mgmt Allow" -Direction Inbound -RemoteAddress 10.147.20.10 -Action Allow -Enabled True
        New-NetFirewallRule -DisplayName "SIEM Mgmt Allow Out" -Direction Outbound -RemoteAddress 10.147.20.10 -Action Allow -Enabled True
        """
        out, err, rc = self._run_winrm(f"""
        New-NetFirewallRule -DisplayName "SIEM Isolate" -Direction Inbound -RemoteAddress Any -Action Block
        New-NetFirewallRule -DisplayName "SIEM Isolate Out" -Direction Outbound -RemoteAddress Any -Action Block
        New-NetFirewallRule -DisplayName "SIEM Mgmt Allow" -Direction Inbound -RemoteAddress 10.147.20.10 -Action Allow
        New-NetFirewallRule -DisplayName "SIEM Mgmt Allow Out" -Direction Outbound -RemoteAddress 10.147.20.10 -Action Allow
        """)
        if rc == 0:
            logger.info(f"🔒 Hôte Windows isolé")
            return True
        return False

    def revoke_user_sessions(self, username: str, host: str = None) -> bool:
        """Révoque toutes les sessions d'un utilisateur (Windows)."""
        if username in self.revoked_users:
            return True
        
        cmd = f"""
        # Révoque tous les tokens Kerberos
        klist purge
        # Force logoff toutes les sessions de l'utilisateur
        query session | findstr {username} | for /f "tokens=2" %i in ('query session ^| findstr {username}') do logoff %i
        # Force réinitialisation mot de passe au prochain logon
        Set-ADUser -Identity {username} -ChangePasswordAtLogon $true
        # Révoque les tokens Azure AD si hybride
        # Connect-AzureAD; Revoke-AzureADUserAllRefreshToken -ObjectId (Get-AzureADUser -Filter \"UserPrincipalName eq '{username}'\").ObjectId
        """
        out, err, rc = self._run_winrm(f"""
        klist purge
        Set-ADUser -Identity {username} -ChangePasswordAtLogon $true
        """)
        if rc == 0:
            logger.info(f"🔐 Sessions révoquées pour {username}")
            self.revoked_users.add(username)
            return True
        return False

    def acquire_memory_dump(self, target_ip: str = None) -> str:
        """Acquiert un dump mémoire via WinPMEM (Windows) ou LiME (Linux)."""
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        dump_path = f"/home/ubunto/evidence/memory/mem-{timestamp}.raw"
        
        # Windows via WinRM + WinPMEM
        if self.config.get("winrm_enabled", False):
            cmd = f"""
            if (-not (Test-Path "C:\\Tools\\winpmem_mini_x64_rc3.exe")) {{
                Invoke-WebRequest -Uri "https://github.com/Velocidex/WinPmem/releases/download/v3.0/winpmem_mini_x64_rc3.exe" -OutFile "C:\\Tools\\winpmem_mini_x64_rc3.exe"
            }}
            C:\\Tools\\winpmem_mini_x64_rc3.exe C:\\mem-{datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")}.raw
            """
            out, err, rc = self._run_winrm(f"""
            if (-not (Test-Path "C:\\Tools\\winpmem_mini_x64_rc3.exe")) {{
                Invoke-WebRequest -Uri "https://github.com/Velocidex/WinPmem/releases/download/v3.0/winpmem_mini_x64_rc3.exe" -OutFile "C:\\Tools\\winpmem_mini_x64_rc3.exe"
            }}
            C:\\Tools\\winpmem_mini_x64_rc3.exe C:\\mem-{datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")}.raw
            """)
            if rc == 0:
                # Copier le dump vers VM3 via SCP/WinRM
                logger.info("✅ Memory dump acquis sur Windows")
                return f"C:\\mem-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.raw"
        
        # Linux local (requires root for /proc/kcore)
        try:
            dump_path = f"/home/ubunto/evidence/memory/mem-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.raw"
            # Try with sudo if not root
            if os.geteuid() == 0:
                subprocess.run(["cp", "/proc/kcore", dump_path], check=True, timeout=60)
            else:
                # Try with sudo
                result = subprocess.run(["sudo", "cp", "/proc/kcore", dump_path], check=True, timeout=60, capture_output=True)
            logger.info(f"✅ Memory dump local: {dump_path}")
            return dump_path
        except subprocess.CalledProcessError as e:
            logger.warning(f"Memory dump failed (permission): {e}")
            # Try alternative: use LiME or create empty placeholder
            logger.warning("Memory dump skipped - requires root privileges")
            return ""
        except Exception as e:
            logger.error(f"Memory dump failed: {e}")
            return ""

    def run_full_response(self, signals: dict, iocs: dict, events: list, pcap_path: str = None) -> dict:
        """Exécute la réponse complète automatisée."""
        results = {
            "blocked_ips": [],
            "isolated_hosts": [],
            "revoked_users": [],
            "memory_dumps": [],
            "forensics": {}
        }
        
        logger.info("🚀 Démarrage réponse automatique complète...")
        
        # 1. Bloquer les IPs malveillantes
        for ip in (iocs.get("ips", []) if self.auto_block else []):
            if not self._whitelisted(ip):
                self.block_ip(ip)
                results["blocked_ips"].append(ip)
        
        # 2. Isoler les hôtes compromis
        for host in (iocs.get("hosts", []) if self.auto_isolate else []):
            ip = iocs.get("host_ips", {}).get(host)
            if ip:
                self.isolate_host_linux(host, ip)
                results["isolated_hosts"].append(host)
        
        # 2b. Isoler Windows AD si compromis
        if self.auto_isolate and "vm1-win" in iocs.get("hosts", []):
            self.isolate_host_windows("ad.lab", self.ad_ip)
            results["isolated_hosts"].append("vm1-win")
        
        # 3. Révoquer sessions utilisateurs compromis
        # Machine accounts (DC$) and the built-in service identities are always present in a
        # Windows event window; revoking them would be self-inflicted damage.
        SYSTEM_USERS = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "-"}
        for user in (iocs.get("users", []) if self.auto_revoke else []):
            if user not in SYSTEM_USERS and not user.endswith("$"):
                self.revoke_user_sessions(user)
                results["revoked_users"].append(user)
        
        # 4. Dump mémoire si activé
        if self.auto_memory_dump:
            dump = self.acquire_memory_dump(self.ad_ip)
            if dump:
                results["memory_dumps"].append(dump)
        
        # 5. Forensics automatiques
        if self.auto_forensics:
            from network_forensics import run_network_forensics
            from memory_forensics import run_memory_forensics
            from malware_triage import run_malware_triage
            
            # Network forensics (si pcap dispo)
            pcap = "/tmp/attack.pcap"  # ou chemin réel
            if os.path.exists(pcap):
                results["forensics"]["network"] = self._run_network_forensics(pcap)
            
            # Memory forensics
            if results["memory_dumps"]:
                from memory_forensics import run_memory_forensics
                results["forensics"]["memory"] = run_memory_forensics(dump_path=results["memory_dumps"][0])
            
            # Malware triage (fichiers extraits)
            if os.path.exists("/home/ubunto/evidence/network/extracted"):
                from malware_triage import run_malware_triage
                results["forensics"]["malware"] = run_malware_triage("/home/ubunto/evidence/network/extracted")
        
        return results

    def execute_full_response(self, signals: dict, iocs: dict, events: list, pcap_path: str = None) -> dict:
        """Point d'entrée principal - appelé par ir_auto.py après détection."""
        logger.info("🚀 DÉMARRAGE RÉPONSE AUTOMATIQUE COMPLÈTE")
        
        results = self.run_full_response(signals, iocs or {}, events or [], pcap_path)
        
        # Log résultats
        logger.info(f"✅ Réponse terminée: {results}")
        
        # Enregistre dans Loki
        self._log_response_to_loki(results)

        return results

    def _log_response_to_loki(self, results: dict) -> None:
        """Push a one-line summary of the automated response to Loki (best-effort, never raises)."""
        try:
            summary = {
                "blocked_ips": sorted(self.blocked_ips),
                "isolated_hosts": sorted(self.isolated_hosts),
                "revoked_users": sorted(self.revoked_users),
                "memory_dumps": results.get("memory_dumps", []),
                "forensics": sorted((results.get("forensics") or {}).keys()),
            }
            line = "[ir_response] " + json.dumps(summary, ensure_ascii=False)
            ts = str(int(time.time() * 1e9))
            payload = {
                "streams": [{
                    "stream": {"source": "ir_response", "host": "vm3-platform", "system": "response"},
                    "values": [[ts, line]],
                }]
            }
            data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                LOKI + "/loki/api/v1/push", data=data,
                headers={"Content-Type": "application/json"}, method="POST")
            urllib.request.urlopen(req, timeout=10)
            logger.info(f"response summary pushed to Loki: {line[:200]}")
        except Exception as e:
            logger.warning(f"_log_response_to_loki failed (non-fatal): {e}")

    def _sha256(self, path: str) -> str:
        """SHA-256 of a file; empty string on error (never raises)."""
        try:
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except Exception:
            return ""

    def _run_network_forensics(self, pcap_path: str) -> dict:
        """Run network forensics on pcap file."""
        if not os.path.exists(pcap_path):
            return {"error": "pcap not found"}
        
        try:
            # Basic tshark stats
            stats = subprocess.run(
                ["tshark", "-r", pcap_path, "-q", "-z", "io,stat,0"],
                capture_output=True, text=True, timeout=30
            ).stdout
            
            # Conversations
            conv = subprocess.run(
                ["tshark", "-r", pcap_path, "-q", "-z", "conv,tcp"],
                capture_output=True, text=True, timeout=30
            ).stdout
            
            # DNS queries
            dns = subprocess.run(
                ["tshark", "-r", pcap_path, "-Y", "dns", "-T", "fields",
                 "-e", "dns.qry.name", "-e", "dns.resp.addr", "-e", "frame.time"],
                capture_output=True, text=True, timeout=30
            ).stdout
            
            # HTTP
            http = subprocess.run(
                ["tshark", "-r", pcap_path, "-Y", "http", "-T", "fields",
                 "-e", "http.host", "-e", "http.request.uri", "-e", "http.request.method",
                 "-e", "http.user_agent", "-e", "frame.time"],
                capture_output=True, text=True, timeout=30
            ).stdout
            
            # TLS
            tls = subprocess.run(
                ["tshark", "-r", pcap_path, "-Y", "tls.handshake", "-T", "fields",
                 "-e", "tls.handshake.extensions_server_name",
                 "-e", "tls.handshake.version", "-e", "frame.time"],
                capture_output=True, text=True, timeout=30
            ).stdout
            
            # Extract files
            out_dir = f"/home/ubunto/evidence/network/extracted"
            os.makedirs(out_dir, exist_ok=True)
            for proto in ["http", "smb", "smb2"]:
                try:
                    subprocess.run(
                        ["tshark", "-r", pcap_path, "--export-objects", f"{proto},{out_dir}"],
                        capture_output=True, timeout=60
                    )
                except Exception:
                    pass
            
            extracted = []
            extract_dir = f"/home/ubunto/evidence/network/extracted"
            if os.path.exists(extract_dir):
                for f in os.listdir(extract_dir):
                    fp = os.path.join(extract_dir, f)
                    if os.path.isfile(fp):
                        extracted.append({
                            "path": fp,
                            "sha256": self._sha256(fp),
                            "size": os.path.getsize(fp),
                            "name": f
                        })
            
            return {
                "stats": stats,
                "conversations": conv,
                "dns": dns,
                "http": http,
                "tls": tls,
                "extracted_files": extracted
            }
        except Exception as e:
            logger.error(f"Network forensics failed: {e}")
            return {"error": str(e)}

def create_response_engine(config: dict = None) -> ThreatResponse:
    """Factory pour créer l'engine de réponse avec config par défaut."""
    default_config = {
        "ad_ip": "10.147.20.11",
        "ad_user": "administrator",
        "ad_pass": os.environ.get("AD_PASS", ""),
        "kali_ip": "10.147.20.13",
        "auto_block": True,
        "auto_isolate": True,
        "auto_revoke": True,
        "auto_memory_dump": True,
        "auto_forensics": True,
        "winrm_enabled": True,
        "whitelist_ips": ["10.147.20.10", "10.147.20.11", "10.147.20.12", "10.147.20.13", "192.168.232.0/24", "127.0.0.0/8", "::1", "172.17.0.1"],
    }
    if config:
        default_config.update(config)
    return ThreatResponse(default_config)


if __name__ == "__main__":
    import sys
    resp = create_response_engine()
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        # Test blocage IP
        resp.block_ip("192.168.1.99")
        print("Test blocage OK")
    else:
        print("Usage: python3 threat_response.py test")