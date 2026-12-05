from spa.redact import redact_value


def test_short_value_fully_redacted():
    assert redact_value("short") == "***redacted***"


def test_long_value_keeps_short_prefix_and_suffix_only():
    raw = "sk_live_51Hc8xyz0000000000000000000000000000000000"

    redacted = redact_value(raw)

    assert raw not in redacted
    assert redacted.startswith(raw[:4])
    assert redacted.endswith(raw[-2:])
    assert "***redacted***" in redacted


def test_empty_value_passthrough():
    assert redact_value("") == ""
