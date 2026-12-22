import pytest
from unittest.mock import MagicMock, PropertyMock

from src import queries


def _make_entry(attrs: dict):
    """Construye un mock de LDAPEntry con atributos simulados."""
    entry = MagicMock()
    entry.entry_dn = "CN=test,DC=lab,DC=local"
    for name, value in attrs.items():
        if isinstance(value, list):
            prop = PropertyMock(return_value=value)
        else:
            prop = PropertyMock(return_value=value)
        setattr(type(entry), name, prop)
    return entry


@pytest.fixture
def mock_conn():
    """Conexión ldap3 simulada con entradas de laboratorio."""
    conn = MagicMock()
    entries = [
        _make_entry({
            "sAMAccountName": "svc_sql",
            "servicePrincipalName": ["MSSQLSvc/db.lab.local:1433"],
            "userAccountControl": 512,
        }),
        _make_entry({
            "sAMAccountName": "svc_web",
            "servicePrincipalName": ["HTTP/web.lab.local"],
            "userAccountControl": 66048,
        }),
    ]
    type(conn).entries = PropertyMock(return_value=entries)
    conn.search.return_value = True
    return conn


def test_find_spn_accounts_calls_correct_filter(mock_conn):
    queries.find_spn_accounts(mock_conn, "DC=lab,DC=local")
    assert mock_conn.search.called
    args, kwargs = mock_conn.search.call_args
    search_filter = kwargs.get("search_filter", args[1] if len(args) > 1 else "")
    assert "servicePrincipalName" in search_filter


def test_find_unconstrained_delegation_calls_correct_filter(mock_conn):
    queries.find_unconstrained_delegation(mock_conn, "DC=lab,DC=local")
    assert mock_conn.search.called
    args, kwargs = mock_conn.search.call_args
    search_filter = kwargs.get("search_filter", args[1] if len(args) > 1 else "")
    assert "524288" in search_filter or "userAccountControl" in search_filter


def test_find_admin_count_calls_correct_filter(mock_conn):
    queries.find_admin_count(mock_conn, "DC=lab,DC=local")
    assert mock_conn.search.called
    args, kwargs = mock_conn.search.call_args
    search_filter = kwargs.get("search_filter", args[1] if len(args) > 1 else "")
    assert "adminCount=1" in search_filter


def test_find_noexpiry_passwords_calls_correct_filter(mock_conn):
    queries.find_noexpiry_passwords(mock_conn, "DC=lab,DC=local")
    assert mock_conn.search.called
    args, kwargs = mock_conn.search.call_args
    search_filter = kwargs.get("search_filter", args[1] if len(args) > 1 else "")
    assert "65536" in search_filter


def test_entry_to_dict_normalizes_list_attributes():
    entry = _make_entry({
        "sAMAccountName": "svc_sql",
        "servicePrincipalName": ["MSSQLSvc/db.lab.local:1433"],
        "userAccountControl": 512,
    })
    result = queries._entry_to_dict(entry)
    assert isinstance(result, dict)
    assert isinstance(result["servicePrincipalName"], list)
    assert result["servicePrincipalName"] == ["MSSQLSvc/db.lab.local:1433"]
