import json
import os
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


# Mapeo de nivel de riesgo a color Rich para la columna Riesgo
COLORES_RIESGO = {
    "CRITICO": "bright_red",
    "ALTO": "dark_orange",
    "MEDIO": "yellow",
    "BAJO": "green",
}

# Etiquetas legibles por módulo de consulta
TITULOS_MODULO = {
    "spn": "Cuentas con servicePrincipalName (SPN)",
    "delegation": "Cuentas con delegación sin restricción",
    "admincount": "Cuentas con adminCount=1",
    "noexpire": "Cuentas con contraseña sin caducidad",
}


class Reporter:
    """Renderiza los hallazgos puntuados en formato tabla, JSON o HTML."""

    def __init__(self, scored_results: dict, formato: str, output_dir: str) -> None:
        """Almacena los resultados y la configuración de salida.

        scored_results: dict con clave por módulo -> lista de hallazgos puntuados.
        formato: 'table' | 'json' | 'html'.
        output_dir: directorio donde se escribirá el informe HTML.
        """
        self.scored_results = scored_results or {}
        self.formato = (formato or "table").lower()
        self.output_dir = output_dir or "."
        self.console = Console()

    def render(self) -> None:
        """Despacha al renderizador correspondiente al formato solicitado."""
        if self.formato == "table":
            self._render_table()
        elif self.formato == "json":
            self._render_json()
        elif self.formato == "html":
            self._render_html()
        else:
            raise ValueError(f"Formato no soportado: {self.formato}")

    def _render_table(self) -> None:
        """Imprime una tabla Rich por módulo y un panel final de resumen."""
        conteos = {"CRITICO": 0, "ALTO": 0, "MEDIO": 0, "BAJO": 0}

        for modulo, hallazgos in self.scored_results.items():
            tabla = Table(
                title=TITULOS_MODULO.get(modulo, modulo),
                show_lines=False,
                header_style="bold cyan",
            )
            tabla.add_column("Cuenta", style="white", no_wrap=True)
            tabla.add_column("Detalle", style="dim")
            tabla.add_column("Riesgo", justify="center")

            for hallazgo in hallazgos:
                riesgo = str(hallazgo.get("riesgo", "BAJO")).upper()
                conteos[riesgo] = conteos.get(riesgo, 0) + 1
                color = COLORES_RIESGO.get(riesgo, "white")
                tabla.add_row(
                    str(hallazgo.get("cuenta", "-")),
                    str(hallazgo.get("detalle", "-")),
                    Text(riesgo, style=f"bold {color}"),
                )

            if not hallazgos:
                tabla.add_row("-", "Sin hallazgos", Text("-", style="dim"))

            self.console.print(tabla)

        resumen = (
            f"[bright_red]CRÍTICO: {conteos.get('CRITICO', 0)}[/]  "
            f"[dark_orange]ALTO: {conteos.get('ALTO', 0)}[/]  "
            f"[yellow]MEDIO: {conteos.get('MEDIO', 0)}[/]  "
            f"[green]BAJO: {conteos.get('BAJO', 0)}[/]"
        )
        self.console.print(Panel(resumen, title="Resumen de riesgo", expand=False))

    def _render_json(self) -> None:
        """Serializa los resultados puntuados a JSON y los imprime por stdout."""
        salida = json.dumps(self.scored_results, indent=2, ensure_ascii=False)
        self.console.print_json(salida)

    def _render_html(self) -> None:
        """Genera un informe HTML autocontenido en output_dir."""
        plantillas_dir = Path(__file__).resolve().parent / "templates"
        env = Environment(
            loader=FileSystemLoader(str(plantillas_dir)),
            autoescape=select_autoescape(["html", "xml"]),
        )
        plantilla = env.get_template("report.html.j2")

        fecha = datetime.now()
        contexto = {
            "fecha": fecha.strftime("%Y-%m-%d %H:%M:%S"),
            "resultados": self.scored_results,
            "titulos": TITULOS_MODULO,
        }
        html = plantilla.render(**contexto)

        os.makedirs(self.output_dir, exist_ok=True)
        nombre = f"adexposer_report_{fecha.strftime('%Y%m%d')}.html"
        ruta = os.path.join(self.output_dir, nombre)
        with open(ruta, "w", encoding="utf-8") as fichero:
            fichero.write(html)

        self.console.print(f"[green]Informe HTML generado:[/] {ruta}")
