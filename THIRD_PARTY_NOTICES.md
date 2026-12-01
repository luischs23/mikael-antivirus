# Componentes de terceros

Mikael Antivirus se distribuye con licencia **GPL-3.0-or-later** (ver [LICENSE](LICENSE)).
El instalador incluye estos componentes de otros autores. Todos tienen licencias
compatibles con la GPL-3.0 y conservan la suya: este archivo es su aviso de autoría.

## Incluidos en el instalador de Windows

| Componente | Licencia | Para qué se usa |
|---|---|---|
| [Python](https://www.python.org/) | PSF-2.0 | Lenguaje en el que está escrita la app |
| [Qt 6](https://www.qt.io/) y [PySide6 / Shiboken6](https://doc.qt.io/qtforpython/) | LGPL-3.0 | Interfaz gráfica |
| [YARA](https://github.com/VirusTotal/yara) y [yara-python](https://github.com/VirusTotal/yara-python) | BSD-3-Clause / Apache-2.0 | Motor de reglas YARA |
| [cryptography](https://github.com/pyca/cryptography) (incluye OpenSSL) | Apache-2.0 o BSD-3-Clause | Cifrado de la cuarentena, firmas Ed25519 |
| [cffi](https://github.com/python-cffi/cffi) / [pycparser](https://github.com/eliben/pycparser) | MIT-0 / BSD-3-Clause | Dependencias de cryptography |
| [watchdog](https://github.com/gorakhargosh/watchdog) | Apache-2.0 | Protección en tiempo real (cambios en carpetas) |
| [psutil](https://github.com/giampaolo/psutil) | BSD-3-Clause | Procesos en ejecución |
| [pywin32](https://github.com/mhammond/pywin32) | PSF-2.0 | Servicio de Windows, tubería con permisos y autoprotección |
| [NumPy](https://numpy.org/) | BSD-3-Clause (y otras permisivas) | Aprendizaje automático |
| [pefile](https://github.com/erocarrera/pefile) | MIT | Análisis de ejecutables de Windows |
| [signify](https://github.com/ralphje/signify) | MIT | Lectura de firmas Authenticode |
| [mscerts](https://github.com/ralphje/mscerts) | MPL-2.0 | Certificados raíz de Microsoft (para signify) |
| [asn1crypto](https://github.com/wbond/asn1crypto), [oscrypto](https://github.com/wbond/oscrypto), [certvalidator](https://github.com/wbond/certvalidator) | MIT | Dependencias de signify |
| [mmh3](https://github.com/hajimes/mmh3) | MIT | Hash MurmurHash3 (características del modelo) |
| [Typer](https://github.com/fastapi/typer), [Rich](https://github.com/Textualize/rich), [shellingham](https://github.com/sarugaku/shellingham), [colorama](https://github.com/tartley/colorama) | MIT / ISC / BSD-3-Clause | Línea de comandos (`mikael-cli`) |
| [Pygments](https://pygments.org/), [markdown-it-py](https://github.com/executablebooks/markdown-it-py), [mdurl](https://github.com/executablebooks/mdurl) | BSD-2-Clause / MIT | Dependencias de Rich |
| [pydantic](https://github.com/pydantic/pydantic), [annotated-types](https://github.com/annotated-types/annotated-types), [typing-extensions](https://github.com/python/typing_extensions), [typing-inspection](https://github.com/pydantic/typing-inspection), annotated-doc | MIT / PSF-2.0 | Dependencias de Typer |

**Qt y la LGPL-3.0.** Las bibliotecas de Qt van como archivos DLL separados dentro de la
carpeta de instalación (`_internal\PySide6`), sin modificar, y puedes reemplazarlas por
otra versión compatible. Su código fuente está en <https://code.qt.io/>.

## Datos que llegan con las actualizaciones de firmas

Los paquetes de firmas se descargan aparte del instalador. Cada paquete guarda la
atribución y la licencia de cada fuente (tabla `package_info`, clave `sources`).

| Fuente | Licencia | Contenido |
|---|---|---|
| [YARA-Forge](https://github.com/YARAHQ/yara-forge) | La de cada autor: solo MIT, Apache-2.0, BSD, CC0 o DRL-1.1 | Reglas YARA |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | MIT | Dominios de phishing |
| Modelo entrenado con [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) | Apache-2.0 | Detección por aprendizaje automático. Ver `desktop/engine/ml/LICENSE-EMBER2024.txt` |

## Página web

La web (`web/`) usa [Next.js](https://nextjs.org/) y [React](https://react.dev/) (MIT),
el SDK de [Firebase](https://github.com/firebase/firebase-js-sdk) (Apache-2.0) y
[hash-wasm](https://github.com/Daninet/hash-wasm) (MIT). Las fuentes tipográficas vienen de
Google Fonts, con licencia SIL Open Font License 1.1.
