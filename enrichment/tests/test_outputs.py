from enrichment.outputs import export_navigator_layer, pseudonymize_username, render_html_report


def test_report_is_french_and_minimised():
    html = render_html_report(
        [
            {
                "title": "Alerte",
                "host": "vm1",
                "score": 90,
                "level": "critical",
                "techniques": ["T1003"],
                "username": "alice",
                "raw": {"secret": "remove"},
            }
        ],
        ["T1003"],
        ["Isoler la machine après validation humaine"],
        "2026-09-23",
    )
    assert "Rapport hebdomadaire" in html
    assert "alice" not in html
    assert "secret" not in html
    assert pseudonymize_username("alice") in html


def test_navigator_layer_is_importable_shape():
    layer = export_navigator_layer({"T1003": 90, "T1105": 70})
    assert layer["domain"] == "enterprise-attack"
    assert [item["techniqueID"] for item in layer["techniques"]] == ["T1003", "T1105"]
