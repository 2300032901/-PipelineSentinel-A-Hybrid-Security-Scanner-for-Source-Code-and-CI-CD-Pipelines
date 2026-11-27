from pipelinesentinel.models import Finding
from pipelinesentinel.secrets import calculate_entropy, scan_secrets, scan_text


def test_detects_password_and_filters_common_placeholders():
    assignment = "pass" + "word = " + '"realistic-but-fake-password"'
    findings = scan_text(
        assignment + "\n"
        'api_key = "YOUR_API_KEY"\n'
        'token = "${TOKEN}"\n',
        "app.py",
    )

    assert len(findings) == 1
    assert findings[0].rule_id == "PS-SECRET-001"
    assert findings[0].severity == "low"
    assert findings[0].confidence == 40
    assert findings[0].line == 1


def test_entropy_and_private_key_detection():
    assert calculate_entropy("") == 0.0
    assert calculate_entropy("aaaa") == 0.0
    assert calculate_entropy("abcd") == 2.0

    findings = scan_text(
        "private_key = '''-----BEGIN " + "PRIVATE KEY-----\n"
        "not-a-real-key\n",
        "keys.py",
    )
    assert any(item.rule_id == "PS-SECRET-002" for item in findings)


def test_high_entropy_secret_is_high_severity():
    assignment = "api_" + "token = "
    findings = scan_text(
        assignment + '"A8f2K9mQ4xP7vR3zT6wB1nY5"\n',
        "settings.py",
    )
    assert findings[0].severity == "high"
    assert scan_text(
        assignment + '"A8f2K9mQ4xP7vR3zT6wB1nY5"\n',
        "tests/test_settings.py",
    )[0].severity == "high"


def test_ignores_secret_named_regex_constants():
    assert scan_text("_KNOWN_TOKEN = re.compile(r'token')", "secrets.py") == []
    assert scan_text("known_token = _KNOWN_TOKEN.search(line)", "secrets.py") == []


def test_json_null_credential_is_not_treated_as_a_secret():
    assert scan_text('{"api_key": null}', "settings.json") == []


def test_scan_secrets_ignores_virtual_environments(tmp_path):
    source = tmp_path / "app.py"
    assignment = "pass" + "word = "
    source.write_text(assignment + '"fake-but-not-a-placeholder"\n', encoding="utf-8")
    virtualenv_file = tmp_path / ".venv" / "lib" / "package.py"
    virtualenv_file.parent.mkdir(parents=True)
    virtualenv_file.write_text(assignment + '"also-fake"\n', encoding="utf-8")

    findings = scan_secrets(tmp_path)
    assert len(findings) == 1
    assert findings[0].file == "app.py"


def test_scans_yaml_configuration_for_secrets(tmp_path):
    setting = "api_" + "token"
    (tmp_path / "settings.yaml").write_text(
        f"{setting}: fake-but-not-a-placeholder\n", encoding="utf-8"
    )

    findings = scan_secrets(tmp_path)

    assert len(findings) == 1
    assert findings[0].file == "settings.yaml"


def test_scans_json_client_secret_key():
    key = "client" + "_secret"
    findings = scan_text(
        f'{{"{key}": "fixture-client-secret-value"}}',
        "settings.json",
    )

    assert len(findings) == 1
    assert findings[0].rule_id == "PS-SECRET-001"


def test_recognizes_more_provider_token_formats():
    key = "gitlab" + "_token"
    credential_value = "glpat-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
    findings = scan_text(f'{key} = "{credential_value}"', "settings.py")

    assert len(findings) == 2
    assert {item.rule_id for item in findings} == {"PS-SECRET-001", "PS-SECRET-003"}
    assert {
        item.rule_id: item.confidence for item in findings
    } == {
        "PS-SECRET-001": 75,
        "PS-SECRET-003": 95,
    }


def test_test_file_context_lowers_confidence_without_dropping_finding():
    key = "pass" + "word"
    value = "let" + "mein"
    findings = scan_text(f'{key} = "{value}"', "tests/test_login.py")

    assert len(findings) == 1
    assert findings[0].severity == "low"
    assert findings[0].confidence == 40
    assert "Test-like context" in findings[0].message


def test_finding_rejects_invalid_severity():
    try:
        Finding("RULE", "urgent", "message", "app.py", 1)
    except ValueError as error:
        assert "Unsupported severity" in str(error)
    else:
        raise AssertionError("Invalid severity should be rejected")
