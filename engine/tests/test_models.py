"""Tests du contrat d'alerte — dont BNF-07, qui est une exigence de sécurité."""

from engine.src.models import Alert, Observable


class TestBNF07PrivateDataNeverLeaves:
    """BNF-07 : aucune IP privée ni nom interne ne doit atteindre une API externe.
    Ce test est la vérification exigée par le cahier des charges."""

    def test_private_ipv4_is_not_public(self):
        for private in ("10.10.10.11", "192.168.1.5", "172.16.0.1", "127.0.0.1"):
            assert Observable(type="ip", value=private).is_public is False

    def test_public_ipv4_is_public(self):
        for public in ("8.8.8.8", "185.220.101.5", "1.1.1.1"):
            assert Observable(type="ip", value=public).is_public is True

    def test_internal_hostname_is_not_public(self):
        for internal in ("vm1-win", "vm3.local", "dc01.corp", "srv.internal", "host.lan"):
            assert Observable(type="domain", value=internal).is_public is False

    def test_public_domain_is_public(self):
        assert Observable(type="domain", value="evil.example.com").is_public is True

    def test_malformed_ip_is_not_public(self):
        assert Observable(type="ip", value="not-an-ip").is_public is False

    def test_alert_only_exposes_public_observables(self):
        alert = Alert(
            rule_id="H-03",
            rule_type="hunt",
            title="test",
            severity="high",
            host="vm1-win",
            observables=[
                Observable(type="ip", value="10.10.10.11"),  # interne
                Observable(type="ip", value="185.220.101.5"),  # public
                Observable(type="domain", value="vm2.local"),  # interne
            ],
        )
        exposed = {o.value for o in alert.public_observables}
        assert exposed == {"185.220.101.5"}


class TestDeduplication:
    """BF-15 — aucun doublon pour un même événement."""

    def _alert(self, host="vm1-win", image="certutil.exe"):
        return Alert(
            rule_id="H-03",
            rule_type="hunt",
            title="t",
            severity="high",
            host=host,
            raw_events=[{"Image": image, "CommandLine": "x"}],
        )

    def test_identical_alerts_share_dedup_key(self):
        assert self._alert().dedup_key == self._alert().dedup_key

    def test_different_host_differs(self):
        assert self._alert().dedup_key != self._alert(host="vm2-linux").dedup_key

    def test_different_event_differs(self):
        assert self._alert().dedup_key != self._alert(image="rundll32.exe").dedup_key
