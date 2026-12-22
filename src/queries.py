"""Consultas LDAP contra Active Directory para ADExposer.

Autor: Javier Garrido Ortiz

Este módulo encapsula las cuatro búsquedas de auditoría que realiza
ADExposer. Cada método devuelve una lista de diccionarios normalizados
con los campos relevantes para la capa de puntuación.
"""

from __future__ import annotations

from typing import Any, Dict, List

from ldap3 import Connection, Entry

# Bits de userAccountControl relevantes para la auditoría
UAC_TRUSTED_FOR_DELEGATION = 0x80000  # 524288
UAC_DONT_EXPIRE_PASSWORD = 0x10000    # 65536


class ADQueries:
    """Ejecuta las consultas de auditoría sobre un Connection ldap3."""

    def __init__(self, connection: Connection, base_dn: str) -> None:
        self.connection = connection
        self.base_dn = base_dn

    def _entry_to_dict(self, entry: Entry, attributes: List[str]) -> Dict[str, Any]:
        """Convierte una Entry de ldap3 en un diccionario Python normalizado.

        Los atributos multivalor se devuelven como lista; los ausentes como
        lista vacía o cadena vacía según corresponda.
        """
        result: Dict[str, Any] = {}
        for attr in attributes:
            value = entry.entry_attributes_as_dict.get(attr)
            if value is None:
                result[attr] = [] if attr in _MULTIVALUED else ""
            elif isinstance(value, list) and len(value) == 1 and attr not in _MULTIVALUED:
                result[attr] = value[0]
            else:
                result[attr] = value
        result["distinguishedName"] = entry.entry_dn
        return result

    def _search(self, search_filter: str, attributes: List[str]) -> List[Dict[str, Any]]:
        """Ejecuta una búsqueda LDAP y normaliza los resultados."""
        self.connection.search(
            search_base=self.base_dn,
            search_filter=search_filter,
            search_scope="SUBTREE",
            attributes=attributes,
        )
        return [self._entry_to_dict(e, attributes) for e in self.connection.entries]

    def find_spn_accounts(self) -> List[Dict[str, Any]]:
        """Cuentas de usuario con servicePrincipalName asignado (kerberoastables)."""
        search_filter = (
            "(&(objectClass=user)(servicePrincipalName=*)(!(objectClass=computer)))"
        )
        attributes = ["sAMAccountName", "servicePrincipalName", "description"]
        return self._search(search_filter, attributes)

    def find_unconstrained_delegation(self) -> List[Dict[str, Any]]:
        """Objetos con el bit TRUSTED_FOR_DELEGATION activo (0x80000)."""
        search_filter = (
            f"(userAccountControl:1.2.840.113556.1.4.803:={UAC_TRUSTED_FOR_DELEGATION})"
        )
        attributes = ["sAMAccountName", "userAccountControl", "objectClass"]
        return self._search(search_filter, attributes)

    def find_admin_count(self) -> List[Dict[str, Any]]:
        """Cuentas de usuario con adminCount=1 (miembros de grupos privilegiados)."""
        search_filter = "(&(adminCount=1)(objectClass=user))"
        attributes = ["sAMAccountName", "adminCount", "memberOf"]
        return self._search(search_filter, attributes)

    def find_noexpiry_passwords(self) -> List[Dict[str, Any]]:
        """Cuentas con contraseña que nunca caduca (bit 0x10000)."""
        search_filter = (
            f"(userAccountControl:1.2.840.113556.1.4.803:={UAC_DONT_EXPIRE_PASSWORD})"
        )
        attributes = ["sAMAccountName", "userAccountControl", "pwdLastSet"]
        return self._search(search_filter, attributes)


# Atributos que AD devuelve como multivalor y deben conservarse como lista
_MULTIVALUED = {"servicePrincipalName", "memberOf", "objectClass"}
