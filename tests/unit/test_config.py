import pytest

from spa.config import SpaConfig, load_config


def test_no_file_returns_safe_shadow_defaults(tmp_path):
    config = load_config(tmp_path)

    assert config.rollout_mode == "shadow"
    assert config.fail_on == "high"
    assert config.require_evidence is False
    assert config.max_findings is None
    assert config.exceptions_path == ".spa-exceptions.json"


def test_loads_values_from_spa_yml(tmp_path):
    (tmp_path / ".spa.yml").write_text(
        "rollout_mode: blocking\nfail_on: critical\nrequire_evidence: true\nmax_findings: 50\n"
    )

    config = load_config(tmp_path)

    assert config.rollout_mode == "blocking"
    assert config.fail_on == "critical"
    assert config.require_evidence is True
    assert config.max_findings == 50


def test_unknown_field_is_rejected():
    with pytest.raises(Exception):
        SpaConfig(not_a_real_field=True)


def test_non_mapping_top_level_raises(tmp_path):
    (tmp_path / ".spa.yml").write_text("- just\n- a\n- list\n")

    with pytest.raises(RuntimeError, match="expected a YAML mapping"):
        load_config(tmp_path)


def test_explicit_path_overrides_repo_root_lookup(tmp_path):
    custom = tmp_path / "custom.yml"
    custom.write_text("rollout_mode: advisory\n")

    config = load_config(tmp_path, path=custom)

    assert config.rollout_mode == "advisory"
