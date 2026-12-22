import socket
import ldap3
from ldap3.core.exceptions import LDAPException, LDAPBindError


class LDAPConnector:
    """Gestiona la conexión LDAP contra un directorio Active Directory."""

    def __init__(self, host: str, port: int, user: str, password: str, base_dn: str):
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.base_dn = base_dn
        self._server = None
        self._connection = None

    def connect(self) -> "LDAPConnector":
        """Establece la conexión usando SIMPLE y, si falla, reintenta con NTLM."""
        self._server = ldap3.Server(self.host, port=self.port, get_info=ldap3.NONE)

        # Primer intento: autenticación SIMPLE (UPN o DN completo)
        try:
            self._connection = ldap3.Connection(
                self._server,
                user=self.user,
                password=self.password,
                authentication=ldap3.SIMPLE,
                auto_bind=True,
                receive_timeout=5,
            )
            return self
        except LDAPBindError as error:
            simple_error = error
        except LDAPException as error:
            raise ConnectionError(
                f"No se pudo conectar a {self.host}:{self.port} por LDAP: {error}"
            ) from error

        # Segundo intento: autenticación NTLM (DOMINIO\usuario)
        try:
            self._connection = ldap3.Connection(
                self._server,
                user=self.user,
                password=self.password,
                authentication=ldap3.NTLM,
                auto_bind=True,
                receive_timeout=5,
            )
            return self
        except LDAPException as error:
            raise ConnectionError(
                f"Fallo de autenticación LDAP en {self.host}:{self.port} "
                f"(SIMPLE: {simple_error}; NTLM: {error})"
            ) from error

    def get_connection(self) -> ldap3.Connection:
        """Devuelve la conexión LDAP activa o lanza si no se ha establecido."""
        if self._connection is None:
            raise ConnectionError("La conexión LDAP no está inicializada; llama antes a connect()")
        return self._connection

    def disconnect(self) -> None:
        """Cierra la conexión LDAP si está abierta."""
        if self._connection is not None:
            try:
                self._connection.unbind()
            except LDAPException:
                pass
            finally:
                self._connection = None

    @staticmethod
    def is_available(host: str, port: int, timeout: float = 2.0) -> bool:
        """Comprueba si el puerto TCP del servidor LDAP acepta conexiones."""
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except (OSError, socket.timeout):
            return False
