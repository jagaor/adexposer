import pytest

from src.scorer import score_findings


@pytest.fixture
def spn_list():
    return [
        {"samAccountName": "svc_sql", "servicePrincipalName": ["MSSQLSvc/db01.lab.local:1433"], "memberOf": []},
        {"samAccountName": "svc_web", "servicePrincipalName": ["HTTP/web01.lab.local"], "memberOf": []},
        {"samAccountName": "svc_share", "servicePrincipalName": ["CIFS/fs01.lab.local"], "memberOf": []},
    ]


@pytest.fixture
def delegation_list():
    return [
        {"samAccountName": "app_deleg", "memberOf": []},
        {"samAccountName": "svc_backup", "memberOf": []},
        {"samAccountName": "sql_agent", "memberOf": []},
    ]


@pytest.fixture
def admin_list():
    return [
        {"samAccountName": "jdoe", "memberOf": ["CN=Domain Admins,CN=Users,DC=lab,DC=local"]},
        {"samAccountName": "mgarcia", "memberOf": ["CN=Enterprise Admins,CN=Users,DC=lab,DC=local"]},
        {"samAccountName": "operador", "memberOf": ["CN=Helpdesk,CN=Users,DC=lab,DC=local"]},
    ]


@pytest.fixture
def noexpiry_list():
    return [
        {"samAccountName": "svc_sql", "servicePrincipalName": ["MSSQLSvc/db01.lab.local:1433"], "memberOf": []},
        {"samAccountName": "legacy_user", "memberOf": []},
        {"samAccountName": "temp_pass", "memberOf": []},
    ]


@pytest.fixture
def findings(spn_list, delegation_list, admin_list, noexpiry_list):
    return score_findings(spn_list, delegation_list, admin_list, noexpiry_list)


def _by_account(findings, name):
    return [f for f in findings["findings"] if f["account"] == name]


def test_spn_critical_when_also_noexpiry(findings):
    entries = _by_account(findings, "svc_sql")
    assert entries, "svc_sql debe aparecer en los hallazgos"
    assert any(e["severity"] == "CRÍTICO" for e in entries), (
        "Una cuenta con SPN y contraseña sin caducidad debe puntuar como CRÍTICO"
    )


def test_spn_high_when_only_spn(findings):
    entries = _by_account(findings, "svc_web")
    assert entries, "svc_web debe aparecer en los hallazgos"
    assert all(e["severity"] == "ALTO" for e in entries), (
        "Una cuenta solo con SPN debe puntuar como ALTO"
    )


def test_delegation_always_critical(findings, delegation_list):
    for cuenta in delegation_list:
        entries = _by_account(findings, cuenta["samAccountName"])
        assert entries, f"{cuenta['samAccountName']} debe aparecer en los hallazgos"
        assert all(e["severity"] == "CRÍTICO" for e in entries), (
            f"La delegación sin restricción de {cuenta['samAccountName']} debe ser CRÍTICO"
        )


def test_admin_count_high_with_admin_group(findings):
    entries = _by_account(findings, "jdoe")
    assert entries, "jdoe debe aparecer en los hallazgos"
    assert all(e["severity"] == "ALTO" for e in entries), (
        "adminCount=1 con pertenencia a Domain Admins debe puntuar como ALTO"
    )


def test_admin_count_medium_no_group(findings):
    entries = _by_account(findings, "operador")
    assert entries, "operador debe aparecer en los hallazgos"
    assert all(e["severity"] == "MEDIO" for e in entries), (
        "adminCount=1 sin grupos privilegiados debe puntuar como MEDIO"
    )


def test_noexpiry_critical_with_spn(findings):
    entries = _by_account(findings, "svc_sql")
    assert any(
        e["module"] == "noexpiry" and e["severity"] == "CRÍTICO" for e in entries
    ), "Una cuenta sin caducidad que además tiene SPN debe ser CRÍTICO"


def test_summary_counts_correctly(findings, spn_list, delegation_list, admin_list, noexpiry_list):
    total_esperado = len(spn_list) + len(delegation_list) + len(admin_list) + len(noexpiry_list)
    assert findings["summary"]["total"] == total_esperado, (
        "summary['total'] debe ser la suma de los hallazgos de los cuatro módulos"
    )
    cuentas_unicas = {f["account"] for f in findings["findings"]}
    assert findings["summary"]["affected_accounts"] == len(cuentas_unicas), (
        "affected_accounts no debe contar cuentas duplicadas entre módulos"
    )
