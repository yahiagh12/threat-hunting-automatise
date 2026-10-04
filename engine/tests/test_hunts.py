"""BF-06 / BNF-05 — les fiches de hunt se chargent sans toucher au moteur."""

import pytest

from engine.src.config import Config
from engine.src.hunts import load_directory, parse_duration
from engine.src.pipeline import labels_for


class TestDuration:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [("30s", 30), ("15m", 900), ("1h", 3600), ("24h", 86400), ("7d", 604800)],
    )
    def test_valid(self, value, expected):
        assert parse_duration(value) == expected

    @pytest.mark.parametrize("value", ["15", "m15", "1 h", "", "abc"])
    def test_invalid_raises(self, value):
        with pytest.raises(ValueError):
            parse_duration(value)


class TestHuntFiles:
    def test_repo_hunts_all_valid(self):
        """Toute fiche commitée doit être valide — sinon le hunt ne tourne jamais."""
        hunts, errors = load_directory(Config.load().hunts_dir)
        assert errors == [], f"fiches invalides : {errors}"
        assert hunts, "aucun hunt trouvé"

    def test_h03_is_present_and_mapped_to_attck(self):
        hunts, _ = load_directory(Config.load().hunts_dir)
        h03 = next(h for h in hunts if h.id == "H-03")
        assert "T1003.001" in h03.attck
        assert h03.frequence_s == 900
        assert "lsass" in h03.requete.lower()


class TestLogsourceMapping:
    """Contrat 1 — si ces correspondances changent, tous les hunts cassent."""

    def test_sysmon_process_access_is_event_10(self):
        assert labels_for("process_access", "windows", None) == {
            "source": "sysmon",
            "event_id": "10",
        }

    def test_sysmon_process_creation_is_event_1(self):
        assert labels_for("process_creation", "windows", None) == {
            "source": "sysmon",
            "event_id": "1",
        }

    def test_linux_auditd(self):
        assert labels_for(None, "linux", "auditd") == {"source": "auditd"}

    def test_unknown_logsource_returns_none(self):
        """Doit renvoyer None, pas un mapping par défaut — sinon on produit
        des requêtes silencieusement vides (R-03)."""
        assert labels_for("dns_query", "macos", None) is None


class TestTiniConfirmedLabels:
    """Alignement sur la configuration Fluent Bit confirmée par Yassine (2026-10-04).
    Loki n'expose que 4 labels : host, source, system, event_id."""

    def test_windows_system_channel_is_not_collected(self):
        """Yassine ne collecte pas le canal System : la règle doit remonter en
        « logsource non couvert » plutôt que viser un flux inexistant."""
        assert labels_for(None, "windows", "system") is None

    def test_collected_sources_still_map(self):
        assert labels_for(None, "windows", "security") == {"source": "winsecurity"}
        assert labels_for(None, "windows", "powershell") == {"source": "powershell"}
        assert labels_for(None, "linux", "sshd") == {"source": "authlog"}

    def test_auditd_field_names_are_mapped(self):
        """auditd n'a ni Image ni CommandLine — sans correspondance, toute règle
        Linux se convertit puis ne remonte jamais rien."""
        from engine.src.pipeline import AUDITD_FIELD_MAP

        assert AUDITD_FIELD_MAP["Image"] == "exe"
        assert AUDITD_FIELD_MAP["CommandLine"] == "proctitle"
