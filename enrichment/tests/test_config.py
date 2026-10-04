import pytest

from enrichment.config import Settings


def test_gmail_defaults_and_environment(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-test")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "abuse-test")
    monkeypatch.setenv("OTX_API_KEY", "otx-test")
    monkeypatch.setenv("SMTP_USERNAME", "analyst@gmail.com")
    settings = Settings.from_environment()
    assert settings.smtp_host == "smtp.gmail.com"
    assert settings.smtp_port == 587
    assert settings.smtp_sender == "analyst@gmail.com"
    settings.validate()


def test_settings_reject_missing_provider_keys(monkeypatch):
    from enrichment import config

    monkeypatch.setattr(config, "_load_dotenv", lambda: None)
    for name in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ValueError, match="missing API configuration"):
        Settings.from_environment().validate()


def test_dotenv_file_is_loaded(tmp_path, monkeypatch):
    from enrichment import config

    dotenv_path = tmp_path / ".env"
    dotenv_path.write_text(
        "VIRUSTOTAL_API_KEY=vt-file\nABUSEIPDB_API_KEY=abuse-file\nOTX_API_KEY=otx-file\n",
        encoding="utf-8",
    )
    for name in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    config._load_dotenv(dotenv_path)
    assert config.Settings.from_environment().virustotal_api_key == "vt-file"
