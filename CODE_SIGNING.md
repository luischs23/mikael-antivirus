# Code signing policy (política de firma de código)

> **Estado:** solicitud a SignPath Foundation **pendiente**. Hasta que se apruebe, los
> instaladores se publican **sin firma Authenticode** y Windows SmartScreen muestra un
> aviso. Cuando se apruebe, este bloque se sustituye por esta línea:
>
> `Free code signing provided by SignPath.io, certificate by SignPath Foundation`
> (con enlaces a <https://about.signpath.io/> y <https://signpath.org/>).

## Qué se firma

Solo los archivos que compila este proyecto, a partir del código de este repositorio y en
GitHub Actions ([`.github/workflows/build.yml`](.github/workflows/build.yml)):

- `MikaelAntivirus.exe`, `mikael-cli.exe`, `mikael-web-host.exe` y `mikael-service.exe`
- `MikaelAmsi.dll` (64 y 32 bits)
- El instalador `MikaelAntivirus-X.Y.Z.exe`

Las bibliotecas de terceros (Python, Qt, etc.) se incluyen tal cual, sin volver a firmarlas.

## Equipo y funciones

| Función | Quién |
|---|---|
| Autores (committers) | [luischs23](https://github.com/luischs23) |
| Revisores (reviewers) | [luischs23](https://github.com/luischs23) |
| Aprobadores (approvers) | [luischs23](https://github.com/luischs23) |

- Todos los miembros usan autenticación en dos pasos en GitHub y en SignPath.
- Cada cambio de alguien que no es del equipo se revisa antes de unirse.
- Cada versión firmada la aprueba a mano un aprobador.

## Privacidad

Mikael Antivirus no envía información a otros sistemas salvo en estos casos. Todos están
descritos en la [política de privacidad](PRIVACY.md), se muestran durante la instalación y
se pueden desactivar desde Configuración:

- **Actualizaciones** (activadas por defecto): consulta y descarga firmas nuevas y
  versiones nuevas del programa desde Google Firebase.
- **Estadísticas anónimas** (desactivadas por defecto).

## Verificación propia de las actualizaciones

Además de Authenticode, cada instalador publicado lleva una firma **Ed25519** que la app
comprueba antes de instalarlo (`desktop/updater/app_updater.py`). La clave privada nunca
está en GitHub ni en la nube.
