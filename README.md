![banner](docs/banner.png)

## Arquitectura

![architecture](docs/architecture.png)

## Demo

![demo](docs/demo.png)

> 🇬🇧 Read this in [English](README.en.md).

![Licencia: MIT](https://img.shields.io/badge/licencia-MIT-green.svg)
![Python](https://img.shields.io/badge/python-3.11-blue.svg)
![Estado](https://img.shields.io/badge/estado-estable-success.svg)

# ADExposer

ADExposer es una herramienta de auditoría ofensiva-defensiva para Active Directory que identifica cuentas con vectores de ataque clásicos: cuentas con `servicePrincipalName` (SPN), delegación sin restricción, `adminCount=1` y contraseñas sin caducidad. Está diseñada para ejecutarse desde un laboratorio de pruebas, incluye un servidor mock local y no requiere infraestructura AD real para funcionar.

## Descripción y motivación

En el contexto de ITDR (Identity Threat Detection and Response), las cuentas de Active Directory son el activo más valioso y, a la vez, el más descuidado. Los siguientes atributos son vectores críticos que los atacantes explotan con frecuencia:

- **`servicePrincipalName` (SPN)**: habilita ataques de Kerberoasting (MITRE ATT&CK [T1558.003](https://attack.mitre.org/techniques/T1558/003/)). Un atacante autenticado puede solicitar tickets TGS para cuentas con SPN y crackearlos offline.
- **Delegación sin restricción (`TRUSTED_FOR_DELEGATION`, bit `0x80000`)**: permite a un atacante comprometer la cuenta y suplantar a cualquier usuario del dominio.
- **`adminCount=1`**: marca cuentas que fueron administradores privilegiados. Suelen conservar permisos residuales y son objetivo prioritario.
- **Contraseñas sin caducidad (`DONT_EXPIRE_PASSWORD`, bit `0x10000`)**: elimina la rotación de credenciales y amplía la ventana de explotación de cualquier filtración.

ADExposer automatiza la detección de estos vectores, los puntúa según combinaciones de riesgo y genera informes en tabla, JSON o HTML autocontenido.

## Arquitectura

```mermaid
flowchart LR
    CLI[CLI Click] --> Connector[connector.py]
    Connector -->|LDAP real| AD[(Active Directory)]
    Connector -->|--mock| Mock[mock_server.py Flask]
    Connector --> Queries[queries.py]
    Queries --> Scorer[scorer.py]
    Scorer --> Reporter[reporter.py]
    Reporter --> Table[Rich table]
    Reporter --> JSON[JSON]
    Reporter --> HTML[Jinja2 HTML]
```

El flujo es lineal: la CLI recibe los parámetros de conexión, la capa de conectividad inicializa el cliente `ldap3` (o el mock Flask), la capa de consultas ejecuta las cuatro búsquedas LDAP, la capa de puntuación aplica la tabla de riesgo y la capa de reporte renderiza el resultado en el formato solicitado.

## Requisitos previos

- Python 3.11 o superior
- Acceso de red a un controlador de dominio LDAP (solo si se audita un AD real)
- Credenciales con permisos de lectura sobre los atributos auditados
- Opcional: `venv` o `virtualenv` para aislar dependencias

## Instalación

```bash
git clone https://github.com/javiergarrido/adexposer.git
cd adexposer
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Uso

### Auditoría contra el mock local

El modo `--mock` no requiere AD real. Arranca el servidor Flask interno y devuelve cuentas de laboratorio preconstruidas.

```bash
python src/main.py audit --mock --format table
python src/main.py audit --mock --format json
python src/main.py audit --mock --format html --output report.html
```

### Auditoría contra un AD real

```bash
python src/main.py audit \
  --host dc01.lab.local \
  --port 389 \
  --user 'LAB\auditor' \
  --password "$AD_PASSWORD" \
  --base-dn 'DC=lab,DC=local' \
  --format html \
  --output adexposer-report.html
```

Las credenciales deben pasarse por variable de entorno o prompt interactivo; nunca se recomienda escribirlas en la línea de comandos en entornos compartidos.

## Módulos de detección

| Módulo | Atributo AD | Riesgo base | MITRE |
| --- | --- | --- | --- |
| SPN | `servicePrincipalName` presente | ALTO | T1558.003 |
| Delegación sin restricción | `userAccountControl & 0x80000` | CRÍTICO | T1558 |
| Admin residual | `adminCount=1` | MEDIO | T1078.002 |
| Contraseña sin caducidad | `userAccountControl & 0x10000` | MEDIO | T1078 |

Cada módulo devuelve una lista normalizada de diccionarios con los atributos relevantes de la cuenta (`sAMAccountName`, `distinguishedName`, `userAccountControl`, `servicePrincipalName`, `adminCount`, `pwdLastSet`).

## Mock Server

El servidor mock puede arrancarse por separado para pruebas manuales o integración continua:

```bash
python src/mock_server.py --port 3890
```

Expone un endpoint que imita respuestas LDAP Search con 8-10 cuentas de laboratorio. Cuando la CLI se ejecuta con `--mock`, apunta automáticamente a `http://127.0.0.1:3890`.

## Scoring de riesgo

La tabla de puntuación combina hallazgos de varios módulos sobre la misma cuenta. Las combinaciones más graves escalan a CRÍTICO:

| Combinación | Nivel |
| --- | --- |
| SPN + `DONT_EXPIRE_PASSWORD` | CRÍTICO |
| Delegación sin restricción (cualquiera) | CRÍTICO |
| SPN + `adminCount=1` | CRÍTICO |
| SPN solo | ALTO |
| `adminCount=1` + `DONT_EXPIRE_PASSWORD` | ALTO |
| `adminCount=1` solo | MEDIO |
| `DONT_EXPIRE_PASSWORD` solo | MEDIO |
| Sin hallazgos | BAJO |

La tabla es configurable desde `src/scorer.py` para adaptarla a la política de riesgo de cada organización.

## Contribución

Las contribuciones son bienvenidas. Antes de abrir un pull request:

1. Ejecuta la suite de pruebas: `pytest -q`.
2. Añade pruebas para cualquier módulo nuevo en `tests/`.
3. Mantén el estilo del código existente y los comentarios en español.
4. No incluyas credenciales, hosts reales ni datos de clientes en los ejemplos.

Para reportar vulnerabilidades en la propia herramienta, abre un issue privado o contacta con el mantenedor.

## Licencia

Distribuido bajo licencia MIT. Consulta el fichero [LICENSE](LICENSE) para el texto completo.

Autor: Javier Garrido Ortiz.
