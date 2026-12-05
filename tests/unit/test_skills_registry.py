from pathlib import Path

from spa.skills.registry import SkillRegistry

SKILLS_DIR = Path(__file__).resolve().parents[2] / "skills"


ALL_SKILL_NAMES = {
    "authentication",
    "authorization",
    "injection",
    "secrets",
    "data-exposure",
    "business-logic",
    "cryptography",
    "infrastructure",
    "dependency-security",
    "ssrf",
    "xss",
    "web-security-config",
}


def test_loads_all_twelve_skills():
    registry = SkillRegistry(SKILLS_DIR)
    names = {skill.name for skill in registry.load()}
    assert names == ALL_SKILL_NAMES


def test_select_matches_authorization_skill_for_view_file():
    registry = SkillRegistry(SKILLS_DIR)
    selected = registry.select(["api/views/accounts.py"])
    assert any(skill.name == "authorization" for skill in selected)


def test_select_matches_secrets_skill_for_config_file():
    registry = SkillRegistry(SKILLS_DIR)
    selected = registry.select(["config/settings.py"])
    assert any(skill.name == "secrets" for skill in selected)


def test_select_returns_empty_for_unrelated_file():
    registry = SkillRegistry(SKILLS_DIR)
    selected = registry.select(["docs/CHANGELOG.md"])
    assert selected == []


def test_select_matches_injection_skill_for_db_file():
    registry = SkillRegistry(SKILLS_DIR)
    selected = registry.select(["api/db.py"])
    assert any(skill.name == "injection" for skill in selected)


def test_select_matches_dependency_security_skill_for_requirements():
    registry = SkillRegistry(SKILLS_DIR)
    selected = registry.select(["requirements.txt"])
    assert any(skill.name == "dependency-security" for skill in selected)


def test_select_matches_infrastructure_skill_for_dockerfile():
    registry = SkillRegistry(SKILLS_DIR)
    selected = registry.select(["Dockerfile"])
    assert any(skill.name == "infrastructure" for skill in selected)


def test_select_matches_authentication_skill_for_auth_module():
    registry = SkillRegistry(SKILLS_DIR)
    selected = registry.select(["app/auth/login.py"])
    assert any(skill.name == "authentication" for skill in selected)


def test_select_matches_ssrf_skill_for_proxy_file():
    registry = SkillRegistry(SKILLS_DIR)
    selected = registry.select(["app/proxy_service/fetcher.py"])
    assert any(skill.name == "ssrf" for skill in selected)


def test_select_matches_xss_skill_for_react_component():
    registry = SkillRegistry(SKILLS_DIR)
    selected = registry.select(["components/Comment.tsx"])
    assert any(skill.name == "xss" for skill in selected)


def test_select_matches_web_security_config_skill_for_middleware():
    registry = SkillRegistry(SKILLS_DIR)
    selected = registry.select(["middleware.ts"])
    assert any(skill.name == "web-security-config" for skill in selected)
