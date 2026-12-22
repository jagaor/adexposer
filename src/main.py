"""Punto de entrada CLI de ADExposer.

Autor: Javier Garrido Ortiz

Define el grupo de comandos Click y el subcomando ``audit`` que orquesta
el flujo completo: conexión LDAP (real o mock), ejecución de las cuatro
consultas de auditoría, puntuación de riesgos y generación del reporte.
"""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel

from connector import LDAPConnector
from mock_server import start_mock_server
from queries import ADQueries
from reporter import Reporter
from scorer import RiskScorer

console = Console()


@click.group()
def cli() -> None:
    """ADExposer: auditoría de cuentas de Active Directory en laboratorio."""


def _arrancar_mock(host: str, port: int) -> None:
    """Lanza el servidor Flask de simulación en un hilo daemon."""
    hilo = threading.Thread(
        target=start_mock_server,
        kwargs={"host": host, "port": port},
        daemon=True,
        name="adexposer-mock",
    )
    hilo.start()
    # Espera breve para que el servidor quede escuchando antes de conectar.
    hilo.join(timeout=0.5)
    time.sleep(0.2)


@cli.command()
@click.option("--host", default="127.0.0.1", show_default=True, help="Host LDAP o mock.")
@click.option("--port", default=3890, type=int, show_default=True, help="Puerto LDAP o mock.")
@click.option("--user", default="mock", show_default=True, help="Usuario de bind.")
@click.option("--password", default="mock", show_default=True, help="Contraseña de bind.")
@click.option(
    "--base-dn",
    default="DC=lab,DC=adexposer,DC=local",
    show_default=True,
    help="Base DN de búsqueda.",
)
@click.option("--mock", is_flag=True, default=False, help="Usa el servidor Flask de simulación.")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["table", "json", "html"]),
    default="table",
    show_default=True,
    help="Formato del reporte.",
)
@click.option(
    "--output-dir",
    default="reports/",
    show_default=True,
    help="Directorio donde se escriben los reportes.",
)
def audit(
    host: str,
    port: int,
    user: str,
    password: str,
    base_dn: str,
    mock: bool,
    output_format: str,
    output_dir: str,
) -> None:
    """Ejecuta la auditoría completa contra un AD real o el servidor mock."""
    if mock:
        console.print(f"[cyan]Iniciando mock server en {host}:{port}...[/cyan]")
        _arrancar_mock(host, port)

    connector = LDAPConnector(
        host=host,
        port=port,
        user=user,
        password=password,
        base_dn=base_dn,
    )

    try:
        connector.connect()
    except Exception as exc:  # noqa: BLE001 - mensaje claro al usuario
        console.print(
            Panel(
                f"No se pudo conectar a {host}:{port}\n{exc}",
                title="[red]Error de conexión LDAP[/red]",
                border_style="red",
            )
        )
        sys.exit(1)

    try:
        queries = ADQueries(connector.connection, base_dn)
        hallazgos = []
        hallazgos.extend(queries.find_spn_accounts())
        hallazgos.extend(queries.find_unconstrained_delegation())
        hallazgos.extend(queries.find_admin_count())
        hallazgos.extend(queries.find_noexpiry_passwords())
    finally:
        connector.close()

    scorer = RiskScorer()
    puntuados = scorer.score_all(hallazgos)

    reporter = Reporter(output_dir=Path(output_dir))
    reporter.render(puntuados, output_format)

    console.print(
        Panel(
            f"Hallazgos analizados: {len(puntuados)}\nFormato: {output_format}\nSalida: {output_dir}",
            title="[green]Auditoría completada[/green]",
            border_style="green",
        )
    )


if __name__ == "__main__":
    cli()
