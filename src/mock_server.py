import json
import threading
from typing import Any, Dict, List

from flask import Flask, jsonify, request

# Constantes de banderas de userAccountControl relevantes para AD
try:
    from connector import (  # type: ignore
        UAC_DONT_EXPIRE_PASSWORD,
        UAC_TRUSTED_FOR_DELEGATION,
    )
except Exception:  # pragma: no cover
    UAC_TRUSTED_FOR_DELEGATION = 0x80000
    UAC_DONT_EXPIRE_PASSWORD = 0x10000


# Cuentas ficticias de laboratorio. Los valores de userAccountControl son
# coherentes con las banderas definidas arriba para que el scorer produzca
# hallazgos realistas sin infraestructura AD real.
MOCK_AD_OBJECTS: List[Dict[str, Any]] = [
    {
        "sAMAccountName": "svc_mssql",
        "servicePrincipalName": ["MSSQLSvc/sql01.lab.local:1433"],
        "userAccountControl": UAC_DONT_EXPIRE_PASSWORD,
        "adminCount": 1,
        "memberOf": ["CN=Domain Admins,CN=Users,DC=lab,DC=local"],
        "distinguishedName": "CN=svc_mssql,CN=Users,DC=lab,DC=local",
        "pwdLastSet": 0,
        "description": "Cuenta de servicio SQL Server",
    },
    {
        "sAMAccountName": "svc_iis",
        "servicePrincipalName": ["HTTP/iis01.lab.local"],
        "userAccountControl": UAC_TRUSTED_FOR_DELEGATION | UAC_DONT_EXPIRE_PASSWORD,
        "adminCount": 0,
        "memberOf": ["CN=Web Servers,CN=Users,DC=lab,DC=local"],
        "distinguishedName": "CN=svc_iis,CN=Users,DC=lab,DC=local",
        "pwdLastSet": 0,
        "description": "Cuenta de servicio IIS con delegación",
    },
    {
        "sAMAccountName": "svc_backup",
        "servicePrincipalName": [],
        "userAccountControl": UAC_DONT_EXPIRE_PASSWORD,
        "adminCount": 0,
        "memberOf": ["CN=Backup Operators,CN=Users,DC=lab,DC=local"],
        "distinguishedName": "CN=svc_backup,CN=Users,DC=lab,DC=local",
        "pwdLastSet": 0,
        "description": "Cuenta de servicio de copias",
    },
    {
        "sAMAccountName": "Administrator",
        "servicePrincipalName": [],
        "userAccountControl": 512,
        "adminCount": 1,
        "memberOf": ["CN=Domain Admins,CN=Users,DC=lab,DC=local"],
        "distinguishedName": "CN=Administrator,CN=Users,DC=lab,DC=local",
        "pwdLastSet": 133000000000000000,
        "description": "Administrador integrado del dominio",
    },
    {
        "sAMAccountName": "jlopez",
        "servicePrincipalName": [],
        "userAccountControl": 512,
        "adminCount": 0,
        "memberOf": ["CN=Developers,CN=Users,DC=lab,DC=local"],
        "distinguishedName": "CN=jlopez,CN=Users,DC=lab,DC=local",
        "pwdLastSet": 133100000000000000,
        "description": "Usuario de desarrollo",
    },
    {
        "sAMAccountName": "WS-DEV01$",
        "servicePrincipalName": [],
        "userAccountControl": UAC_TRUSTED_FOR_DELEGATION,
        "adminCount": 0,
        "memberOf": [],
        "distinguishedName": "CN=WS-DEV01,OU=Workstations,DC=lab,DC=local",
        "pwdLastSet": 133200000000000000,
        "description": "Equipo de desarrollo con delegación",
    },
    {
        "sAMAccountName": "guest",
        "servicePrincipalName": [],
        "userAccountControl": 66048,
        "adminCount": 0,
        "memberOf": [],
        "distinguishedName": "CN=guest,CN=Users,DC=lab,DC=local",
        "pwdLastSet": 0,
        "description": "Cuenta invitada deshabilitada",
    },
    {
        "sAMAccountName": "svc_ldap",
        "servicePrincipalName": ["ldap/ldap01.lab.local"],
        "userAccountControl": 512,
        "adminCount": 0,
        "memberOf": ["CN=Service Accounts,CN=Users,DC=lab,DC=local"],
        "distinguishedName": "CN=svc_ldap,CN=Users,DC=lab,DC=local",
        "pwdLastSet": 133150000000000000,
        "description": "Cuenta de servicio LDAP",
    },
    {
        "sAMAccountName": "helpdesk1",
        "servicePrincipalName": [],
        "userAccountControl": 512,
        "adminCount": 1,
        "memberOf": ["CN=Helpdesk,CN=Users,DC=lab,DC=local"],
        "distinguishedName": "CN=helpdesk1,CN=Users,DC=lab,DC=local",
        "pwdLastSet": 133180000000000000,
        "description": "Operador de helpdesk",
    },
    {
        "sAMAccountName": "svc_reporting",
        "servicePrincipalName": ["HTTP/reporting.lab.local"],
        "userAccountControl": UAC_DONT_EXPIRE_PASSWORD,
        "adminCount": 0,
        "memberOf": ["CN=Service Accounts,CN=Users,DC=lab,DC=local"],
        "distinguishedName": "CN=svc_reporting,CN=Users,DC=lab,DC=local",
        "pwdLastSet": 0,
        "description": "Cuenta de servicio de informes",
    },
]


def get_mock_data(filter_str: str) -> List[Dict[str, Any]]:
    """Selecciona objetos mock según el filtro LDAP recibido.

    La detección se hace por subcadena del filtro, ya que el servidor mock
    no implementa un motor LDAP completo. Se cubren los cuatro módulos de
    auditoría: SPN, delegación sin restricción, adminCount y contraseñas
    sin caducidad.
    """
    filtro = (filter_str or "").lower()

    if "serviceprincipalname" in filtro:
        return [o for o in MOCK_AD_OBJECTS if o.get("servicePrincipalName")]

    if "admincount" in filtro:
        return [o for o in MOCK_AD_OBJECTS if o.get("adminCount") == 1]

    if "trusted_for_delegation" in filtro or "524288" in filtro:
        return [
            o
            for o in MOCK_AD_OBJECTS
            if int(o.get("userAccountControl", 0)) & UAC_TRUSTED_FOR_DELEGATION
        ]

    if "dont_expire_password" in filtro or "65536" in filtro:
        return [
            o
            for o in MOCK_AD_OBJECTS
            if int(o.get("userAccountControl", 0)) & UAC_DONT_EXPIRE_PASSWORD
        ]

    # Filtro genérico (por ejemplo, (objectClass=user)): devuelve todo.
    return list(MOCK_AD_OBJECTS)


def create_app() -> Flask:
    """Construye la aplicación Flask que simula el endpoint LDAP Search."""
    app = Flask(__name__)

    @app.get("/health")
    def health() -> Any:
        return jsonify({"status": "ok"})

    @app.post("/ldap/search")
    def ldap_search() -> Any:
        payload = request.get_json(silent=True) or {}
        filter_str = payload.get("filter", "")
        attributes = payload.get("attributes") or []

        resultados = get_mock_data(filter_str)

        # Si el cliente pide atributos concretos, se proyectan; si no, se
        # devuelven los objetos completos.
        if attributes:
            proyectados = []
            for obj in resultados:
                proyectados.append(
                    {k: v for k, v in obj.items() if k in attributes}
                )
            resultados = proyectados

        return jsonify({"result": resultados, "count": len(resultados)})

    return app


def start_mock_server(host: str = "127.0.0.1", port: int = 3890) -> threading.Thread:
    """Arranca el servidor Flask en un hilo en segundo plano.

    Devuelve el hilo para que el llamante pueda unirlo o detenerlo.
    """
    app = create_app()

    def _run() -> None:
        app.run(host=host, port=port, debug=False, use_reloader=False)

    hilo = threading.Thread(target=_run, daemon=True)
    hilo.start()
    return hilo


if __name__ == "__main__":
    # Ejecución directa: arranca el servidor mock y bloquea el proceso.
    app = create_app()
    app.run(host="127.0.0.1", port=3890, debug=False, use_reloader=False)
