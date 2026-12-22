"""Capa de puntuación de riesgo para ADExposer.

Recibe los hallazgos crudos de la capa de consultas y asigna un nivel de
riesgo (CRÍTICO, ALTO, MEDIO, BAJO) a cada uno según combinaciones de
atributos. Autor: Javier Garrido Ortiz.
"""

from typing import Any, Dict, List


class RiskScorer:
    """Asigna niveles de riesgo a los hallazgos de enumeración AD."""

    CRITICAL = "CRÍTICO"
    HIGH = "ALTO"
    MEDIUM = "MEDIO"
    LOW = "BAJO"

    def __init__(self) -> None:
        # Conjuntos de sAMAccountName para cruzar hallazgos entre módulos.
        self._spn_names: set[str] = set()
        self._noexpiry_names: set[str] = set()

    @staticmethod
    def _account_name(entry: Dict[str, Any]) -> str:
        """Devuelve el sAMAccountName normalizado en minúsculas."""
        name = entry.get("sAMAccountName") or entry.get("samaccountname") or ""
        if isinstance(name, list):
            name = name[0] if name else ""
        return str(name).strip().lower()

    @staticmethod
    def _is_disabled(entry: Dict[str, Any]) -> bool:
        """Comprueba el bit ACCOUNTDISABLE (0x2) de userAccountControl."""
        uac = entry.get("userAccountControl", 0)
        try:
            return bool(int(uac) & 0x2)
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _member_of(entry: Dict[str, Any]) -> List[str]:
        """Normaliza memberOf a una lista de cadenas."""
        raw = entry.get("memberOf") or entry.get("memberof") or []
        if isinstance(raw, str):
            return [raw]
        return [str(g) for g in raw]

    def _score_spn(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        """SPN con contraseña sin caducidad es CRÍTICO; SPN solo es ALTO."""
        name = self._account_name(entry)
        if name and name in self._noexpiry_names:
            level = self.CRITICAL
            reason = "Cuenta con SPN y contraseña sin caducidad (kerberoasting trivial)"
        else:
            level = self.HIGH
            reason = "Cuenta con servicePrincipalName expuesta a Kerberoasting"
        return {**entry, "risk_level": level, "risk_reason": reason}

    def _score_delegation(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        """La delegación sin restricción se considera siempre CRÍTICO."""
        reason = "Delegación sin restricción habilitada (TRUSTED_FOR_DELEGATION)"
        return {**entry, "risk_level": self.CRITICAL, "risk_reason": reason}

    def _score_admin_count(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        """adminCount=1 en grupo privilegiado es ALTO; en otro caso MEDIO."""
        groups = " ".join(self._member_of(entry)).lower()
        if "admin" in groups or "operator" in groups:
            level = self.HIGH
            reason = "adminCount=1 y pertenencia a grupo privilegiado"
        else:
            level = self.MEDIUM
            reason = "adminCount=1 sin pertenencia directa a grupo privilegiado"
        return {**entry, "risk_level": level, "risk_reason": reason}

    def _score_noexpiry(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        """Contraseña sin caducidad: CRÍTICO con SPN, ALTO activa, BAJO deshabilitada."""
        name = self._account_name(entry)
        if name and name in self._spn_names:
            level = self.CRITICAL
            reason = "Contraseña sin caducidad en cuenta con SPN"
        elif self._is_disabled(entry):
            level = self.LOW
            reason = "Contraseña sin caducidad en cuenta deshabilitada"
        else:
            level = self.HIGH
            reason = "Contraseña sin caducidad en cuenta activa"
        return {**entry, "risk_level": level, "risk_reason": reason}

    def score_all(
        self,
        spn_list: List[Dict[str, Any]],
        delegation_list: List[Dict[str, Any]],
        admin_count_list: List[Dict[str, Any]],
        noexpiry_list: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Puntúa todos los hallazgos y devuelve el resultado agrupado."""
        # Índices cruzados por sAMAccountName.
        self._spn_names = {self._account_name(e) for e in spn_list if self._account_name(e)}
        self._noexpiry_names = {
            self._account_name(e) for e in noexpiry_list if self._account_name(e)
        }

        scored_spn = [self._score_spn(e) for e in spn_list]
        scored_delegation = [self._score_delegation(e) for e in delegation_list]
        scored_admin = [self._score_admin_count(e) for e in admin_count_list]
        scored_noexpiry = [self._score_noexpiry(e) for e in noexpiry_list]

        all_findings = scored_spn + scored_delegation + scored_admin + scored_noexpiry

        summary: Dict[str, Any] = {
            self.CRITICAL: 0,
            self.HIGH: 0,
            self.MEDIUM: 0,
            self.LOW: 0,
            "total": len(all_findings),
            "affected_accounts": 0,
        }
        accounts: set[str] = set()
        for finding in all_findings:
            level = finding["risk_level"]
            if level in summary:
                summary[level] += 1
            name = self._account_name(finding)
            if name:
                accounts.add(name)
        summary["affected_accounts"] = len(accounts)

        return {
            "spn": scored_spn,
            "delegation": scored_delegation,
            "admin_count": scored_admin,
            "noexpiry": scored_noexpiry,
            "summary": summary,
        }
