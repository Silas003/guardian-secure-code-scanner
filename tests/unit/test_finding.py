from spa.finding import Finding, compute_fingerprint


def _base_kwargs(**overrides):
    kwargs = dict(
        scanner="llm_skill_review",
        skill="authorization",
        rule_id="authz.bola",
        severity="high",
        file="api/views/accounts.py",
        line_start=5,
        line_end=5,
        message="Broken object-level authorization",
        code_snippet="return Account.objects.get(id=account_id)",
        run_mode="diff",
    )
    kwargs.update(overrides)
    return kwargs


def test_finding_create_computes_fingerprint():
    finding = Finding.create(**_base_kwargs())
    expected = compute_fingerprint(
        "authorization",
        "api/views/accounts.py",
        "return Account.objects.get(id=account_id)",
    )
    assert finding.id == expected


def test_fingerprint_stable_across_line_shift():
    finding_a = Finding.create(**_base_kwargs(line_start=5, line_end=5))
    finding_b = Finding.create(**_base_kwargs(line_start=42, line_end=42))
    assert finding_a.id == finding_b.id


def test_fingerprint_stable_across_whitespace_reformatting():
    snippet = "return Account.objects.get(id=account_id)"
    reformatted = "  return   Account.objects.get(id=account_id)  "
    finding_a = Finding.create(**_base_kwargs(code_snippet=snippet))
    finding_b = Finding.create(**_base_kwargs(code_snippet=reformatted))
    assert finding_a.id == finding_b.id


def test_fingerprint_differs_on_different_snippet():
    vulnerable_snippet = "return Account.objects.get(id=account_id)"
    fixed_snippet = "return Account.objects.get(id=account_id, owner=request.user)"
    finding_a = Finding.create(**_base_kwargs(code_snippet=vulnerable_snippet))
    finding_b = Finding.create(**_base_kwargs(code_snippet=fixed_snippet))
    assert finding_a.id != finding_b.id


def test_default_triage_is_not_run():
    finding = Finding.create(**_base_kwargs())
    assert finding.triage.verdict == "not_run"
    assert finding.suppressed is False
