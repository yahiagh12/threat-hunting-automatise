from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _load_dotenv(path: str | Path = ".env") -> None:
    """Load simple KEY=VALUE entries without printing or overriding the shell."""
    dotenv_path = Path(path)
    if not dotenv_path.exists():
        return
    for line in dotenv_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        name, value = stripped.split("=", 1)
        name = name.strip()
        value = value.strip().strip("\"'")
        if name and name not in os.environ:
            os.environ[name] = value


@dataclass(frozen=True)
class Settings:
    virustotal_api_key: str
    abuseipdb_api_key: str
    otx_api_key: str
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_sender: str = ""
    smtp_recipient: str = ""
    discord_webhook_url: str = ""

    @classmethod
    def from_environment(cls) -> Settings:
        _load_dotenv()
        return cls(
            virustotal_api_key=os.environ.get("VIRUSTOTAL_API_KEY", ""),
            abuseipdb_api_key=os.environ.get("ABUSEIPDB_API_KEY", ""),
            otx_api_key=os.environ.get("OTX_API_KEY", ""),
            smtp_host=os.environ.get("SMTP_HOST", "smtp.gmail.com"),
            smtp_port=int(os.environ.get("SMTP_PORT", "587")),
            smtp_username=os.environ.get("SMTP_USERNAME", ""),
            smtp_password=os.environ.get("SMTP_PASSWORD", ""),
            smtp_sender=os.environ.get("SMTP_SENDER", os.environ.get("SMTP_USERNAME", "")),
            smtp_recipient=os.environ.get("SMTP_RECIPIENT", ""),
            discord_webhook_url=os.environ.get("DISCORD_WEBHOOK_URL", ""),
        )

    def validate(self) -> None:
        placeholders = {"", "replace-with-a-new-key"}
        missing = [
            name
            for name, value in {
                "VIRUSTOTAL_API_KEY": self.virustotal_api_key,
                "ABUSEIPDB_API_KEY": self.abuseipdb_api_key,
                "OTX_API_KEY": self.otx_api_key,
            }.items()
            if value in placeholders
        ]
        if missing:
            raise ValueError(f"missing API configuration: {', '.join(missing)}")
