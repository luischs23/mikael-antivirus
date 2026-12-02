# Mikael Antivirus

Antivirus para Windows con interfaz de escritorio (Python + PySide6) y página web oficial
con panel de administración (Next.js + Firebase). Monorepo.

> Estado: **las 10 fases están completadas (versión 1.0.0)**: detección por hash SHA-256,
> reglas YARA y heurística; escaneo rápido, completo y personalizado; cuarentena cifrada;
> protección en tiempo real; interfaz gráfica con bandeja; actualización de firmas desde
> Firebase con verificación de integridad y firma digital; CLI; página web con panel de
> administración; e **instalador para Windows** con inicio automático.
>
> **Fase 11:** paquetes de firmas creados desde fuentes públicas (YARA-Forge) filtradas
> por licencia y con atribución (`signatures sync-feeds`).
>
> **Fase 12:** detección por **aprendizaje automático**: un modelo entrenado con EMBER2024
> reconoce ejecutables maliciosos por su estructura (`ml download/prepare/train`).
>
> **Fase 13:** **protección de scripts con AMSI**: un proveedor en C++ deja que Mikael
> analice el código de PowerShell, VBScript/JScript y macros de Office *antes* de que se
> ejecute, y bloquea lo malicioso (`amsi install/status/test`).
>
> **Fase 14:** **anti-ransomware por comportamiento**: archivos señuelo y detección de
> documentos que se cifran; el programa culpable se congela y el usuario decide si
> terminarlo o reanudarlo (`ransomware status/kill/resume`).
>
> **Fase 15:** **protección web y de correo**: extensión para Chrome/Edge que bloquea sitios
> de phishing y malware conocidos, aviso si un archivo se descargó de uno de ellos, y análisis
> de correos (`.eml` y buzones de Thunderbird): adjuntos y enlaces engañosos.
>
> **Fase 16:** **código abierto y distribución**: licencia GPL-3.0, la app **se actualiza
> sola** (instaladores con firma Ed25519 que se verifica antes de instalar,
> `self-update` / `release sign`), compilación en GitHub Actions preparada para la firma
> de código gratuita de SignPath, y política de privacidad en la web y en el instalador.
>
> **Fase 17:** **inspector de red defensivo**: seguridad del Wi-Fi, DNS cambiados,
> dispositivos nuevos en la red, servicios peligrosos abiertos en el equipo y puertos
> abiertos por UPnP en el router, sin escanear ni atacar a otros equipos (`network scan`).
>
> **Fase 18:** **herramientas**: destructor de archivos (sobrescribe antes de borrar),
> comprobación de contraseñas filtradas sin enviar la contraseña (k-anonimato) y **modo no
> molestar** durante juegos o pantalla completa (`tools shred/password/quiet`).
>
> **Fase 19:** **servicio de Windows y autoprotección**: la protección en tiempo real corre
> como SYSTEM aunque la ventana esté cerrada y vigila a todos los usuarios del equipo; solo
> un administrador puede detenerla o debilitarla, se reinicia sola si se cae y la app avisa
> si alguien la detiene (`service install/status/pause/resume`).
>
> **Fase 20:** **privacidad**: qué programas usan la cámara y el micrófono (con aviso en
> cuanto uno empieza, más fuerte si está en una carpeta sospechosa) y búsqueda de
> documentos con tarjetas, cédulas, cuentas, contraseñas o claves privadas, mostrados
> siempre ocultos (`privacy devices/scan`).
>
> Compilar el instalador: [desktop/build/README.md](desktop/build/README.md).
> Instrucciones de la web: [web/README.md](web/README.md).
>
> **SQLite es la base principal** y todo funciona sin internet. Firebase es secundario:
> distribuye actualizaciones y, más adelante, se encargará del panel web.

## Estructura

```
MikaelAntivirus/
├── desktop/                 App de escritorio (Python)
│   ├── engine/              Motor: hash, firmas, YARA, heurística, escáner, cuarentena, historial
│   ├── protection/          Tiempo real: archivos (watchdog), procesos (psutil) y scripts (AMSI)
│   ├── native/amsi/         (Fase 13) proveedor AMSI en C++ (MikaelAmsi.dll, 64 y 32 bits)
│   ├── browser/extension/   (Fase 15) extensión de Chrome/Edge (protección web)
│   ├── core/                Fábrica compartida por la CLI y la GUI
│   ├── database/            SQLite local (schema.sql, db.py, preferencias, rules/)
│   ├── config/              settings.toml + carga tipada
│   ├── gui/                 Interfaz PySide6 (vistas, workers, tema, bandeja)
│   ├── updater/             (Fase 7) actualizador de firmas
│   ├── build/               (Fase 10) PyInstaller + Inno Setup
│   ├── tests/               pytest
│   └── main.py              CLI
├── web/                     (Fase 8-9) Next.js
├── firebase/                (Fase 7) reglas de seguridad
└── docs/
```

## Requisitos

- Windows 10/11
- Python 3.12 o superior (`python --version`)

## Instalación (app de escritorio)

Todos los comandos se ejecutan en PowerShell **dentro de `desktop/`**.

```powershell
cd desktop
python -m venv .venv                       # 1. crear el entorno virtual
.\.venv\Scripts\Activate.ps1               # 2. activarlo (verás "(.venv)" en el prompt)
python -m pip install --upgrade pip
pip install -r requirements-dev.txt        # 3. dependencias (app + pruebas)
```

> Si PowerShell bloquea `Activate.ps1`, ejecuta una vez:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`
>
> En VS Code: `Ctrl+Shift+P` → *Python: Select Interpreter* → elige `desktop\.venv`.

- `requirements.txt`: lo que la app necesita para funcionar (se empaquetará).
- `requirements-dev.txt`: además, herramientas de pruebas y calidad (no se empaquetan).

## Interfaz gráfica

```powershell
python main.py gui                  # abre la aplicación
python main.py gui --minimized      # arranca oculta en la bandeja (para el inicio con Windows)
```

| Pantalla | Qué hace |
|----------|----------|
| **Panel** | Estado de la protección (activar/desactivar), último escaneo, amenazas de los últimos 7 días, archivos en cuarentena y detecciones recientes |
| **Escaneo** | Rápido, completo, carpeta o archivo, con barra de progreso, cancelación y tabla de resultados. Lo malicioso se aísla solo; lo sospechoso se puede aislar con "Aislar seleccionados" |
| **Cuarentena** | Restaurar (en su sitio o en otra carpeta), verificar integridad o eliminar definitivamente |
| **Historial** | Escaneos realizados y todas las amenazas detectadas (por escaneo o en tiempo real) |
| **Configuración** | Tema (claro, oscuro o el de Windows), notificaciones, bandeja, tiempo real, procesos, cuarentena automática, umbral heurístico y exclusiones |

- **La ventana nunca se congela.** El escaneo corre en un `QThread` y la protección en tiempo
  real en sus propios hilos; ambos hablan con la ventana solo mediante señales de Qt.
- **Bandeja del sistema.** Al cerrar la ventana, la app sigue protegiendo desde el icono junto
  al reloj (se puede desactivar). Desde ahí puedes hacer un escaneo rápido, activar o
  desactivar la protección o salir. Las amenazas generan una notificación de Windows.
- **Preferencias en SQLite.** `config/settings.toml` guarda los valores por defecto; lo que
  cambias en Configuración se guarda en la base de datos y se aplica encima. Así una
  actualización de la app no borra tus ajustes.
- Los escaneos hechos desde la CLI también aparecen en el Historial.

## Uso de la CLI

```powershell
python main.py --help

# Tipos de escaneo
python main.py quick-scan                             # rápido: carpetas críticas (~1 min)
python main.py full-scan                              # completo: todas las unidades fijas
python main.py scan C:\Users\TuUsuario\Downloads      # personalizado
python main.py scan archivo.exe otra\carpeta          # varios objetivos

# Opciones comunes a los tres
python main.py scan C:\ruta --show-issues             # ver omitidos/errores
python main.py scan C:\ruta --json                    # salida JSON (para scripts)
python main.py scan C:\ruta -x '*.iso' -x C:\ruta\juegos   # exclusiones extra
python main.py full-scan --no-estimate                # empezar sin contar antes (sin %)

# Utilidades
python main.py hash archivo.exe                       # ver SHA-256
python main.py signatures count                       # nº de firmas
python main.py signatures add <sha256> "Nombre.Amenaza"
python main.py signatures import firmas.txt           # formato: sha256;nombre
```

Códigos de salida de los escaneos: `0` limpio, `1` amenazas encontradas, `2` error de uso,
`130` cancelado con `Ctrl+C`. Al cancelar se muestra el informe parcial.

### Qué revisa cada escaneo

| Tipo | Ubicaciones | Límite de tamaño |
|------|-------------|------------------|
| **Rápido** | Descargas y Escritorio (2 niveles), `%TEMP%` y `Windows\Temp` (3 niveles), `AppData\Roaming` y `AppData\Local` (2 niveles), carpetas de Inicio (completas) | 64 MB |
| **Completo** | Todas las unidades fijas (`C:\`, `D:\`...). Extraíbles opcionales; de red nunca | 512 MB |
| **Personalizado** | Las rutas que indiques | 512 MB |

Antes de escanear se **cuentan** los archivos (solo metadatos, es rápido) para mostrar un
porcentaje real. Los enlaces simbólicos y *junctions* se omiten para evitar bucles.

### Cómo decide el motor (veredictos)

Cada archivo se lee **una sola vez** del disco y pasa por tres motores, de más certero a menos:

| Motor | Qué hace | Veredicto posible |
|-------|----------|-------------------|
| **Hash** | Compara el SHA-256 con la base de firmas. Si coincide, no se ejecutan los demás | MALICIOSO |
| **YARA** | Busca patrones definidos en `database/rules/*.yar` (detecta variantes) | MALICIOSO o SOSPECHOSO, según la regla |
| **Heurística** | Suma puntos por indicios; con 60 o más → sospechoso | SOSPECHOSO |

Indicios de la heurística:

| Indicio | Puntos |
|---------|-------:|
| Carácter RTLO (invierte el texto) en el nombre | 70 |
| Doble extensión (`factura.pdf.exe`) | 60 |
| Ejecutable disfrazado (contenido PE con extensión `.jpg`, `.pdf`...) | 60 |
| Muchos espacios antes de la extensión | 40 |
| Ejecutable en Inicio automático | 35 |
| Código PE con entropía ≥ 7.2 (cifrado/empaquetado) | 30 |
| Ejecutable en la Papelera | 30 |
| Ejecutable en `%TEMP%`, `Windows\Temp` o `Public` | 25 |
| Sección PE escribible y ejecutable | 25 |
| Punto de entrada PE anómalo | 25 |
| Secciones de empaquetador (UPX, ASPack, Themida...) | 20 |
| Cabeceras PE dañadas | 15 |

YARA y la entropía necesitan el archivo en memoria, así que solo se aplican a archivos de
hasta 64 MB (`[detection] content_limit_mb`). Los más grandes pasan por hash y por la
heurística de nombre, ubicación y cabeceras.

Puedes desactivar motores o ajustar el umbral en `config/settings.toml` (`[yara]`, `[heuristics]`).

### Cuarentena

```powershell
python main.py scan C:\ruta --quarantine        # aísla automáticamente lo MALICIOSO
python main.py quick-scan -q                    # igual, en el escaneo rápido
python main.py quarantine add archivo.exe       # aislar a mano (p. ej. un SOSPECHOSO)
python main.py quarantine list                  # ver qué hay (Id corto de 8 caracteres)
python main.py quarantine verify d503f8d4       # comprobar que está íntegro
python main.py quarantine restore d503f8d4      # devolverlo a su ruta original
python main.py quarantine restore d503f8d4 --to C:\otra\carpeta
python main.py quarantine delete d503f8d4       # borrarlo para siempre (pide confirmación)
```

Cómo funciona:

1. El archivo se **cifra con AES-256-GCM** en `desktop/data/quarantine/<id>.mkq`. Cifrado, no
   se puede ejecutar y otros antivirus no lo vuelven a detectar. GCM detecta cualquier
   manipulación: un `.mkq` alterado no se restaura.
2. Los metadatos (ruta original, hash, amenaza, fecha) se guardan en SQLite.
3. Solo entonces se borra el original. **Si algo falla, se deshace todo y el original queda
   intacto**. Por ejemplo, si el archivo está en ejecución, Windows no deja borrarlo; ciérralo y repite.

Solo se aíslan automáticamente las amenazas **maliciosas**. Las **sospechosas** (heurística)
pueden ser falsos positivos: revísalas y usa `quarantine add` si quieres aislarlas.

La clave AES está en `desktop/data/quarantine.key`, protegida con **DPAPI de Windows**: solo
tu cuenta de usuario en este equipo puede usarla. **Si la borras, no podrás restaurar** lo que
haya en cuarentena (sí eliminarlo).

### Protección en tiempo real

```powershell
python main.py realtime                  # vigila carpetas y procesos (Ctrl+C para detener)
python main.py realtime --report-only    # solo avisa: no aísla ni termina procesos
python main.py realtime --no-processes   # solo carpetas
python main.py realtime --no-files       # solo procesos (y scripts)
python main.py realtime --no-scripts     # sin AMSI
python main.py realtime --no-ransomware  # sin anti-ransomware
```

| Vigila | Cómo | Qué hace con lo MALICIOSO |
|--------|------|---------------------------|
| **Archivos** nuevos, modificados o renombrados en Descargas, Escritorio, Documentos, `%TEMP%` e Inicio | watchdog (Windows avisa de cada cambio) | Lo aísla en cuarentena |
| **Procesos** nuevos | psutil, cada 2 segundos | Termina el proceso y aísla su ejecutable |
| **Scripts** de PowerShell, VBScript/JScript, macros de Office y .NET, *antes* de ejecutarse | AMSI (ver abajo) | Bloquea su ejecución |
| **Ransomware**: programas que cifran tus documentos | Comportamiento + señuelos (ver abajo) | Lo congela y te pregunta |

Lo **sospechoso** solo se notifica. Configuración en `[realtime]` de `config/settings.toml`
(carpetas, patrones ignorados, intervalo, política de respuesta).

Detalles:

- **Espera a que el archivo termine de escribirse** (1 s sin cambios) antes de analizarlo.
  Una descarga genera cientos de eventos y solo se analiza una vez.
- Las descargas a medias (`*.crdownload`, `*.part`...) se ignoran. Se analizan cuando el
  navegador las renombra al nombre final.
- Si un archivo está bloqueado por otro programa, se reintenta (0.5 s, 1 s, 2 s...).
- **Caché de veredictos**: un ejecutable que no ha cambiado no se vuelve a analizar.
- Nunca se terminan el propio antivirus, su proceso padre ni los procesos del sistema (PID 0 y 4).
- Limitación: es un programa de usuario, así que detecta un proceso **después** de que
  arranca (hasta 2 s). Bloquearlo *antes* de que se ejecute requiere un driver de kernel,
  como hacen los antivirus comerciales.

### Protección de scripts (AMSI)

Mucho malware moderno no es un `.exe`: es una línea de PowerShell ofuscada que se
descifra a sí misma en memoria, o una macro de Word. Ni el monitor de archivos ni el de
procesos lo ven. **AMSI** (*Antimalware Scan Interface*) es la "ventanilla" de Windows por
la que PowerShell, Windows Script Host, Office y .NET enseñan a los antivirus el código
**ya desofuscado** justo antes de ejecutarlo.

```
PowerShell ──► amsi.dll (Windows) ──► MikaelAmsi.dll (C++, dentro de PowerShell)
                                          │  tubería con nombre, límite de 2 s
                                          ▼
                               App de Mikael (Python) ──► motor: hash, YARA, heurística
                                          │
               AMSI_RESULT_DETECTED ◄──── bloquear / permitir
```

**Por qué hace falta C++.** Windows carga el proveedor como una DLL **dentro de cada
proceso** que usa AMSI. No puede ser Python (habría que meter un intérprete entero en cada
PowerShell). La DLL es mínima: lee el contenido, se lo pregunta a la app por una tubería
y devuelve la respuesta. Las firmas y reglas son las mismas del resto del antivirus.

Activarlo (una vez, en una terminal **de administrador**; el instalador lo ofrece como
casilla):

```powershell
.\native\amsi\build.ps1                  # compila la DLL (64 y 32 bits); necesita Visual Studio C++
python main.py amsi install              # copia la DLL a Archivos de programa y la registra
python main.py amsi status               # ¿registrada? ¿la app escucha?
python main.py amsi test                 # envía EICAR como lo haría PowerShell -> BLOQUEADO
python main.py amsi uninstall            # quitarla
```

Con la protección en tiempo real activa, abre un PowerShell **nuevo** y escribe la cadena
EICAR: PowerShell se negará a ejecutarla. (Defender, que también es proveedor AMSI,
probablemente la bloquee antes; en el historial de Mikael verás si también la recibió.)

| Resultado | Qué pasa |
|-----------|----------|
| MALICIOSO (firma o regla YARA) | Se **bloquea** (`[amsi] block_malicious`) y se avisa |
| SOSPECHOSO (reglas de scripts, heurística) | Se **permite**, pero queda en el historial y se avisa |
| App cerrada, colgada o con error | Se **permite** (*fail-open*): un fallo nuestro nunca rompe PowerShell ni Word |

Decisiones y seguridad:

- **La DLL vive en `C:\Program Files\Mikael Antivirus\AMSI`**, no en la carpeta de la app.
  La app se instala por usuario, en una carpeta que cualquier programa del usuario puede
  modificar; si la DLL se cargara desde ahí, un malware sin privilegios podría cambiarla y
  ejecutarse dentro de un PowerShell de administrador.
- Cada usuario tiene su tubería (`\\.\pipe\MikaelAntivirus.Amsi.<SID>`), solo accesible
  por ese usuario y SYSTEM. La DLL se conecta en modo *identificación* (el servidor no puede
  hacerse pasar por ella) y solo habla con un servidor que pertenezca al **mismo usuario**.
- AMSI entrega el texto en UTF-16: se analiza tal cual y convertido a UTF-8, para que las
  reglas YARA (escritas para texto normal) funcionen.
- PowerShell puede pedir el mismo análisis muchas veces: caché por SHA-256 y un solo aviso
  por minuto para el mismo contenido y proceso.
- Si la app no responde en 2 s, la DLL permite y no vuelve a preguntar durante 10 s (así
  PowerShell no se queda esperando en cada comando).
- Límite de 8 MiB por análisis (lo que exceda se marca como truncado).
- La DLL **no está firmada** (un certificado de firma de código cuesta dinero). Windows no
  lo exige por defecto; si el equipo tiene `HKLM\SOFTWARE\Microsoft\AMSI\FeatureBits = 2`,
  no la cargará (`amsi status` lo avisa).
- Desde la Fase 19 la app se instala para todo el equipo (Archivos de programa), así que
  el `mikael-cli.exe` que ejecuta `amsi install` ya no está en una carpeta modificable.

### Anti-ransomware

Cada ransomware nuevo tiene una firma distinta, pero todos **hacen** lo mismo: recorren
tus carpetas y cifran los documentos. Mikael vigila Documentos, Escritorio e Imágenes
(configurable en `[ransomware]`) y suma puntos por cada señal en una ventana de 10 s:

| Señal | Puntos |
|-------|--------|
| Un **archivo señuelo** cambió de contenido o de nombre | 100 (alarma inmediata) |
| Un señuelo desapareció | 60 |
| Una extensión típica añadida (`informe.docx.locked`) | 35 |
| Una nota de rescate (`HOW_TO_DECRYPT.txt`) | 30 |
| Un documento cuyo contenido ya no es de su tipo y parece aleatorio (cifrado) | 20 |
| Una extensión desconocida añadida (`informe.docx.x7k2`) | 10 |

Con 100 puntos salta la alarma. Muchos cambios normales (`git`, compilar, descomprimir)
no suman nada: solo cuentan cambios que delatan un cifrado.

**Señuelos.** Dos archivos ocultos por carpeta (`!!!_mikael_senuelo.docx` y
`zzz_mikael_senuelo.pdf`): muchos ransomware recorren las carpetas en orden alfabético,
así que uno cae de los primeros. Nadie legítimo tiene motivos para tocarlos.

**¿Quién fue?** Windows dice *qué* archivo cambió, pero no *quién* (eso exige un driver de
kernel). Mikael anota cada segundo los bytes escritos por cada proceso (en una sola
llamada a Windows, ~10 ms) y busca al que **empezó** a escribir mucho más que antes; no al
que más escribe, porque una descarga grande escribe sin parar y es inocente. Después lo
**verifica**: lo congela 1,5 s y, si siguen apareciendo documentos cifrados, no era él (se
reanuda y se prueba el siguiente). Los procesos que no se dejan congelar (otro antivirus)
se saltan.

Cuando lo confirma, el programa queda **congelado** (no pierde nada) y la app pregunta:
**Terminar y aislar** o **Es mío: reanudar** (p. ej. una copia de seguridad que cifra a
propósito; no se volverá a detener en esta sesión). Desde la terminal:

```powershell
python main.py ransomware status          # carpetas y estado de los señuelos
python main.py ransomware kill PID        # terminar y aislar su ejecutable
python main.py ransomware resume PID      # reanudar
python main.py ransomware remove-decoys   # quitar los señuelos (también al desinstalar)
```

Salvaguardas: nunca se congelan el propio Mikael ni procesos críticos de Windows; al
terminar, no se aíslan intérpretes (`python.exe`, `powershell.exe`...): el culpable es el
script que ejecutaban. Limitación: algunos archivos se cifran antes de que reaccione (en
las pruebas, 5 de 40 con un archivo cada 0,15 s); por eso las copias de seguridad siguen
siendo imprescindibles.

Las pruebas usan un **simulador inerte** (`tests/ransomware_simulator.py`): solo crea sus
propios archivos en una carpeta temporal y los sobrescribe con bytes aleatorios. No es
malware: no cifra (no hay clave), no toca nada que no haya creado y se niega a funcionar
fuera de `%TEMP%`.

### Protección web y de correo

**De dónde salen los dominios maliciosos.** De listas públicas con licencia libre
verificada, igual que las reglas de la Fase 11: **Phishing.Database** (MIT, dominios de
phishing activos). *The Block List Project* está desactivada (mezcla listas de terceros y su
licencia real no está clara) y *URLhaus* no se usa (sus condiciones prohíben redistribuir).
El administrador las mete en el paquete de firmas con `signatures sync-feeds`. Cada dominio
se guarda como un número de 8 bytes (su hash): ~400.000 dominios ocupan ~4 MB.

Se bloquean el dominio de la lista y sus subdominios (`malo.com` → también
`login.malo.com`). La lista blanca `[web] allow_domains` gana siempre.

#### Navegador (Chrome y Edge)

```
Pestaña ──► extensión de Mikael ──► mikael-web-host.exe ──► lista de dominios del paquete
                 │  (native messaging: el navegador arranca el puente; no hace falta la app)
                 ▼
   página "Mikael bloqueó este sitio" ── Volver / Continuar de todos modos (queda en el historial)
```

Instalación (una vez; el instalador ya registra el puente):

```powershell
python main.py web install-host      # registra el puente en Chrome y Edge (sin administrador)
python main.py web status            # ¿registrado? ¿cuántos dominios hay?
python main.py web check https://sitio.sospechoso.example/
```

Después, en `chrome://extensions` (o `edge://extensions`): activa el **modo desarrollador**
→ **Cargar descomprimida** → carpeta `desktop/browser/extension` (en la app instalada, el
acceso directo "Extensión del navegador" del menú Inicio). Publicarla en la tienda de Chrome
requiere una cuenta de desarrollador de pago; por eso se carga a mano. Gracias a la clave
pública de su `manifest.json`, su identificador es siempre `pfhpdobkncekbehbiaefpfmalmaniigc`,
y el puente solo acepta a esa extensión.

Si Mikael no responde en 2 s, la página se abre (nunca se rompe la navegación) y el icono de
la extensión muestra **!**. Limitación de Manifest V3: la extensión no puede detener la
petición antes de que salga; redirige la pestaña en cuanto empieza a navegar.

#### Descargas

Windows marca cada archivo descargado con su origen ("Mark of the Web": el flujo oculto
`Zone.Identifier` con `HostUrl` y `ReferrerUrl`). Si viene de un dominio malicioso conocido,
el análisis lo marca **SOSPECHOSO** (`Web.MaliciousSource`). `python main.py web origin
ARCHIVO` muestra de dónde vino.

#### Correo

Los `.eml` se analizan en los escaneos y en tiempo real; los buzones de Thunderbird, a
petición:

```powershell
python main.py email scan correo.eml carpeta\       # .eml y buzones mbox
python main.py email scan --thunderbird            # todos los perfiles de Thunderbird
```

| Qué se revisa | Resultado |
|---------------|-----------|
| Adjuntos (ya decodificados), con el motor completo: firmas, YARA, heurística, ML | Lo que diga el motor (un adjunto malicioso → correo MALICIOSO) |
| Enlace a un dominio de la lista | SOSPECHOSO (`Web.MaliciousLink`) |
| El texto muestra un sitio y el enlace lleva a otro (`www.mibanco.com` → `mibanco.login.xyz`) | SOSPECHOSO (`Phish.Link.Deceptive`) |
| Enlace a una IP, dominio `xn--` que imita a otro, o `https://banco.com@malo.com/` | SOSPECHOSO |

No se toca la conexión con el servidor de correo (eso exigiría descifrar el TLS); Outlook
y Gmail web quedan cubiertos por la protección del navegador al abrir los enlaces.

### Inspector de red (defensivo)

Pantalla **Red** de la app, o `python main.py network scan` (`--json`, `--no-upnp`).
Revisa tu equipo y tu red **sin atacar a nadie**: nunca escanea puertos de otros equipos
ni prueba contraseñas.

| Revisión | Cómo | Avisa de |
|---|---|---|
| Wi-Fi | `netsh wlan show interfaces` | Red abierta o WEP (peligro), WPA/TKIP (revisar) |
| DNS | Registro de Windows (`NameServer` / `DhcpNameServer`) | DNS cambiados **a mano** a un servidor desconocido (lo que hace el malware DNSChanger). Un filtro local como Cloudflare WARP se informa, no se alarma |
| Dispositivos | Tabla ARP del propio PC (pasiva) | Dispositivos **nuevos** en la red. La primera vez se guardan como punto de partida (`network_devices`, una lista por router) |
| Puertos | `psutil`, solo este equipo | Escritorio remoto, VNC, Telnet, FTP, WinRM o bases de datos abiertos a la red |
| UPnP | Consulta estándar al propio router (SSDP + `GetGenericPortMappingEntry`) | Puertos abiertos hacia internet y para qué equipo. Solo se habla con la puerta de enlace |

**Vigilancia automática:** con la app abierta (o en la bandeja), cada 5 minutos se relee la
tabla ARP (unos 300 ms, sin escanear a nadie). Si se conecta un dispositivo nuevo a una red
ya conocida, aparece una notificación, una sola vez por dispositivo. Se desactiva en
Configuración → Protección → «Avisarme si se conecta un dispositivo nuevo a mi red».

Ponle nombre a tus dispositivos desde la pantalla o con
`python main.py network rename <MAC> "Móvil de Ana"`. `network devices` lista todos.
`network scan` devuelve el código 1 si hay algo que revisar.

### Herramientas (Fase 18)

Pantalla **Herramientas** de la app, o `python main.py tools ...`.

**Destructor de archivos** (`tools shred <rutas> [--passes N] [--yes]`): sobrescribe el
contenido con datos aleatorios, lo vacía, le cambia el nombre por uno aleatorio y lo borra.
Nunca sigue enlaces ni uniones (*junctions*): borra el enlace, no lo que hay al otro lado.
Se niega a tocar la raíz de una unidad, Windows, Archivos de programa, ProgramData, la
carpeta del usuario o Documentos enteros, ni los datos de Mikael. En discos **SSD** no se
puede garantizar al 100 % (el disco reparte las escrituras); para ellos lo más seguro es
BitLocker.

**¿Se ha filtrado tu contraseña?** (`tools password`, o `--stdin` para scripts): usa
[Pwned Passwords](https://haveibeenpwned.com/Passwords) con *k-anonimato*: se calcula la
huella SHA-1 y solo se envían sus **5 primeros caracteres**; la comparación se hace en el
equipo. Código de salida 1 si está filtrada. (La búsqueda por correo de Have I Been Pwned es
de pago y no se incluye.)

**Modo no molestar:** Windows avisa (`SHQueryUserNotificationState`) si hay un juego o una
aplicación a pantalla completa o el modo presentación. Mientras tanto, los avisos leves
(firmas actualizadas, versión nueva…) se guardan y se muestran juntos al terminar; las
**amenazas se avisan siempre** y la protección nunca se pausa. Se desactiva en
Configuración → Apariencia. `tools quiet` muestra el estado actual.

### Servicio de Windows y autoprotección (Fase 19)

El instalador (ahora como administrador, en `C:\Program Files`) instala el servicio
**MikaelAntivirus**, que corre como SYSTEM y arranca con Windows:

```text
mikael-service.exe (SYSTEM) ── vigila Descargas, Escritorio… de TODOS los usuarios,
       │                       procesos y ransomware; cuarentena en C:\ProgramData
       │  tubería con permisos  (\\.\pipe\MikaelAntivirus.Service)
       ▼
MikaelAntivirus.exe (cada usuario) ── panel: estado, avisos, decisiones, AMSI (scripts)
```

**Quién puede hacer qué.** Cualquier usuario consulta el estado, recibe los avisos,
refuerza la configuración y reanuda la protección. Lo que la **debilita** (pausarla,
desactivar partes, añadir exclusiones, subir el umbral, reanudar un proceso congelado,
restaurar desde la cuarentena) exige un **administrador elevado**: la app lo repite
con `mikael-cli` pasando por la pantalla de UAC. Así un virus que corre como el usuario
no puede apagar el antivirus pidiéndoselo al servicio.

**Autoprotección (sin controlador del núcleo):**

| Medida | Cómo |
|---|---|
| Solo un administrador puede detener el servicio | Lista de permisos del servicio (los usuarios pueden consultarlo y arrancarlo, no pararlo) |
| Se reinicia solo si se cae | Acciones de recuperación: 5 s, 10 s y 30 s |
| Su proceso no se puede terminar ni manipular | Lista de permisos del proceso: los demás solo ven su nombre |
| Sus datos no se pueden tocar | `C:\ProgramData\MikaelAntivirus`: solo SYSTEM y administradores |
| Nadie puede suplantarlo | La tubería se crea con `FIRST_PIPE_INSTANCE` y sin permiso de "crear instancias" para usuarios; la app comprueba que al otro lado está el `mikael-service.exe` instalado, en la sesión de servicios |
| Aviso de manipulación | Si el servicio deja de responder, la app avisa ("La protección se ha detenido") e intenta arrancarlo |

**Salvaguardas por correr como SYSTEM** (`engine/system_safety.py`): lo que esté en
Windows, Archivos de programa o `ProgramData\Microsoft` solo se avisa, nunca se aísla ni
se termina (un falso positivo no puede romper Windows); nunca se congelan ni terminan
procesos del sistema; y los borrados se hacen **por handle tras comprobar la ruta real**,
para que un virus no pueda cambiar una carpeta por un enlace (*junction*) y conseguir que
SYSTEM borre otro archivo. Los señuelos no se escriben a través de enlaces.

Límite honesto: un programa que ya es **administrador** puede saltarse todo esto (por
ejemplo con el privilegio de depuración). Impedirlo exige un controlador del núcleo
firmado por Microsoft y el modo "proceso protegido" (ELAM/PPL).

```powershell
python main.py service status        # estado del servicio y de su autoprotección
python main.py service pause         # como administrador
python main.py service run           # probarlo en una consola, sin instalarlo
python main.py service quarantine list
```

### Privacidad (Fase 20)

Pantalla **Privacidad** de la app, o `python main.py privacy ...`.

**Cámara y micrófono** (`privacy devices`): Windows anota en el registro de cada usuario
qué programa usó la cámara o el micrófono y cuándo
(`HKCU\...\CapabilityAccessManager\ConsentStore\webcam|microphone`, valores
`LastUsedTimeStart`/`LastUsedTimeStop`). Si empezó y no ha parado, está en uso ahora.
Con la app abierta se revisa cada 5 s y se avisa **una vez por cada uso nuevo**; el aviso
es grave si el programa está en Temp, Descargas, Escritorio o Público (donde no se
instalan programas). Se desactiva en Configuración → Protección. Solo se lee: bloquear la
cámara de verdad exigiría un controlador del núcleo.

**Documentos con datos sensibles** (`privacy scan [carpetas]`): busca en Documentos,
Escritorio y Descargas (texto, `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`; los PDF no):

| Dato | Cómo se evita confundirlo con otro número |
|---|---|
| Tarjeta | 13–19 cifras que cumplen el algoritmo de Luhn y empiezan como una tarjeta |
| Cédula / documento | Solo si va precedido de "cédula", "C.C.", "documento de identidad", "NIT"… |
| Cuenta bancaria | Solo tras "cuenta de ahorros", "cuenta corriente", "número de cuenta"… |
| Contraseña escrita | "contraseña: …", "password = …" |
| Clave privada | El bloque `-----BEGIN … PRIVATE KEY-----` |

Los datos **nunca** se guardan ni se muestran completos (`•••• 1111`). Desde la pantalla
se abre la carpeta o se destruye el archivo con el destructor de la Fase 18.

### Actualización de firmas (Firebase)

Configura el proyecto en `desktop/.env` (copia `desktop/.env.example`):

```ini
FIREBASE_PROJECT_ID=mikael-antivirus
```

```powershell
python main.py update --check      # ¿hay versión nueva?
python main.py update              # descargar, verificar e instalar
python main.py update --rollback   # volver a la versión anterior
```

La GUI busca actualizaciones sola (cada 6 h) y tiene el botón **Configuración → Buscar
actualizaciones**.

Cómo se instala un paquete de forma segura:

1. Se lee `signatures/latest` en Firestore: versión, URL, SHA-256, tamaño y firma.
2. Se descarga **solo por HTTPS** a un archivo `.part`, con límite de tamaño.
3. Se verifican el **tamaño**, el **SHA-256** y, si configuraste una clave pública, la
   **firma digital Ed25519**.
4. Se valida el contenido: SQLite íntegro, tablas, hashes válidos y reglas YARA que compilan.
5. Se activa cambiando un puntero en la base principal **en una sola transacción**. La
   versión anterior se conserva como respaldo para `--rollback`.

Si cualquier paso falla, no cambia nada. Las firmas descargadas viven en
`data/signatures/signatures-N.db`, **separadas** de tus datos (`data/mikael.db`: historial,
cuarentena, preferencias y firmas propias), que nunca se reemplazan.

Cómo publicar paquetes, desplegar las reglas de seguridad y configurar la firma digital:
ver [firebase/README.md](firebase/README.md).

**Telemetría:** es opcional y está **desactivada por defecto**. Se activa en Configuración y
envía una vez al día solo cifras anónimas (versión, escaneos y amenazas de 7 días), nunca
rutas ni datos personales.

### Fuentes externas de firmas (para el administrador)

En vez de escribir todas las firmas a mano, el administrador puede crear un paquete con
reglas y hashes de **fuentes públicas**, filtradas por licencia:

```powershell
cd desktop
python main.py signatures sync-feeds data\paquetes\signatures-2.db --version 2 --dry-run   # solo informe
python main.py signatures sync-feeds data\paquetes\signatures-2.db --version 2 --sign-key C:\ruta\clave.pem
```

El comando muestra qué fuentes entran, cuáles se excluyen y por qué, y el bloque JSON para
publicarlo desde **/admin → Firmas** (igual que `build-package`). Solo se descargan **texto
de reglas y hashes**, nunca muestras de malware.

| Fuente | Qué aporta | Estado |
| --- | --- | --- |
| [YARA-Forge](https://github.com/YARAHQ/yara-forge) (paquete `core`) | ~2 000 reglas YARA de 11 repositorios | Activa, filtrada por licencia |
| [MalwareBazaar](https://bazaar.abuse.ch/) (abuse.ch) | hashes de malware reciente | **Desactivada** hasta tener permiso |
| Listas propias (`hash_lists`) | archivos `sha256;nombre` | Opcional |

**Licencias.** YARA-Forge reúne reglas de muchos autores y cada repositorio tiene su
licencia. Solo entran los que usan una licencia permisiva: MIT, Apache-2.0, BSD-2/3-Clause,
CC0 o DRL-1.1 (`[feeds] allowed_licenses`). Se excluyen GPL, Elastic, "sin licencia",
desconocidas y textos que mezclan varias licencias (ante la duda, fuera). El texto de cada
regla conserva su autor y referencias, y el paquete guarda la **atribución** de cada fuente
(tabla `package_info`, clave `sources`), como exige la DRL.

**Las reglas de YARA-Forge entran como SOSPECHOSAS**: no indican gravedad, así que avisan
pero nunca ponen nada en cuarentena por sí solas.

**MalwareBazaar.** Sus condiciones solo permiten uso sin ánimo de lucro y prohíben obras
derivadas sin consentimiento. El conector está hecho, pero no se usa hasta que:

1. Escribas a abuse.ch/Spamhaus (https://abuse.ch/contact/) explicando el proyecto y
   recibas permiso **por escrito**.
2. Crees una Auth-Key gratuita en https://auth.abuse.ch/ y la pongas en `desktop/.env`
   como `ABUSECH_AUTH_KEY=...` (nunca va al instalador ni a git).
3. Cambies `malwarebazaar_permission_confirmed = true` en `[feeds]`.

Las carpetas de paquetes descargados (`data/signatures`) se excluyen de los escaneos: su
contenido son reglas YARA y se detectarían a sí mismas.

### Aprendizaje automático (modelo EMBER2024)

Además de firmas y reglas, Mikael puede usar un **modelo de aprendizaje automático** que
reconoce ejecutables maliciosos que nadie ha catalogado todavía, por su estructura:
importaciones, secciones, entropía, cabeceras, cadenas de texto y firma digital
(2568 características por archivo).

**Cómo se entrena.** Con [EMBER2024](https://huggingface.co/datasets/joyce8/EMBER2024)
(licencia Apache-2.0), un conjunto público con las *características* de millones de
ejecutables ya etiquetados como malware o limpios. **No contiene archivos**: nunca se
descarga malware. Lo hace el administrador una vez, en su equipo:

```powershell
cd desktop
pip install -r requirements-ml.txt          # LightGBM y huggingface_hub (no van en el instalador)
python main.py ml download                  # ~7,6 GB (Win32 + Win64, parte "test", y "challenge")
python main.py ml prepare                   # convierte cada archivo en 2568 números (~5 GB)
python main.py ml train                     # entrena, elige el umbral y muestra las métricas
python main.py ml score C:\ruta\programa.exe --model data\ml\modelo.mlm   # probarlo
```

Necesita unos 13 GB libres y 16 GB de RAM. `ml train` muestra:

- **AUC** (1 = perfecto): lo bien que separa malware de archivos limpios.
- **Umbral**: elegido para que como mucho **1 de cada 1000** programas limpios dé alarma
  (`--target-fpr 0.001`).
- **Malware detectado** con ese umbral y en el conjunto **challenge** (malware evasivo).

La validación es honesta: el modelo aprende con los archivos más antiguos y se evalúa con
los más recientes, igual que en la vida real.

**Cómo se publica.** El modelo viaja dentro del paquete de firmas (firmado con Ed25519):

```powershell
python main.py signatures sync-feeds data\paquetes\signatures-3.db --version 3 `
    --ml-model data\ml\modelo.mlm --sign-key C:\ruta\clave.pem
```

Para probarlo antes sin publicarlo: `[ml] model_file = 'data/ml/modelo.mlm'` en
`settings.toml`.

**Qué hace en la app.** Solo analiza ejecutables PE de hasta 32 MB (`[ml]
max_file_size_mb`) y, como mucho, los marca como **SOSPECHOSOS** (`ML.PE.Sospechoso`,
con la probabilidad en los detalles). Nunca pone nada en cuarentena por sí solo: un
modelo estadístico acierta mucho, pero no siempre.

Detalles técnicos:

- `engine/ml/features.py` adapta el extractor de EMBER2024 (Apache-2.0, ver
  `engine/ml/LICENSE-EMBER2024.txt`). Una prueba con 150 programas de Windows dio vectores
  idénticos al original.
- La app no incluye LightGBM ni scikit-learn (más de 150 MB con SciPy): evalúa los árboles
  con NumPy (`engine/ml/model.py`) y las pruebas comprueban que el resultado es igual al de
  LightGBM.
- Se omite el análisis del directorio de excepciones de x64 (hace que pefile vaya unas
  2,5 veces más rápido); sus 4 avisos se ignoran también al entrenar, para que el modelo
  no dependa de algo que la app no calcula. Un ejecutable típico tarda ~70 ms.
- `signify` está fijado a `< 0.8` porque EMBER2024 calculó la firma digital con esa versión.

### Exclusiones (`config/settings.toml`)

```toml
[exclusions]
paths = ['%USERPROFILE%\Videos', 'D:\Juegos']     # carpeta o archivo concretos
patterns = ['*.iso', 'node_modules', '?:\pagefile.sys']
```

- Patrón **sin** `\` ni `:` → se compara con el **nombre** (`*.iso`, `node_modules`).
- Patrón **con** `\` o `:` → se compara con la **ruta completa** (`?:\pagefile.sys`).
- Una carpeta excluida no se recorre (ahorra tiempo). En Windows no importan las mayúsculas.
- Por defecto se excluyen `pagefile.sys`, `hiberfil.sys`, `swapfile.sys` y
  `System Volume Information`, que Windows mantiene siempre bloqueados.

La base de datos se crea automáticamente en `desktop/data/mikael.db` (configurable en
`config/settings.toml` o con `--db`). Trae incorporada la firma de prueba EICAR.

### Probar una detección real de punta a punta

Windows Defender borra el archivo EICAR en cuanto se escribe, así que para ver una detección
en tu equipo usa un archivo inofensivo y registra su hash como "firma":

```powershell
"esto es un malware de mentira" | Out-File -Encoding ascii prueba\falso.exe   # crea la carpeta 'prueba' antes
python main.py hash prueba\falso.exe                     # copia el hash
python main.py signatures add <hash> "Test.Demo"
python main.py scan prueba                               # -> AMENAZAS ENCONTRADAS
```

### Probar YARA y la heurística a mano (con archivos inofensivos)

```powershell
mkdir prueba
"hola" | Out-File prueba\factura.pdf.exe        # doble extensión → SOSPECHOSO (heurística)
python main.py scan prueba
```

> Los archivos de prueba que crea `pytest` quedan en `%TEMP%\pytest-of-<usuario>` y el escaneo
> rápido los detectará (son inofensivos, pero tienen nombres como `factura.pdf.exe`). Puedes
> borrar esa carpeta sin problema.

## Pruebas y calidad

```powershell
pytest                                   # todas las pruebas
pytest -v tests/test_scanner.py          # un archivo, con detalle
pytest --cov=engine --cov-report=term-missing
pytest -m "not eicar_disk"               # evita escribir EICAR en disco
pytest tests/gui                         # solo la interfaz (sin abrir ventanas: modo offscreen)
ruff check .                             # estilo y errores comunes
ruff format .                            # formateo automático
mypy                                     # verificación de tipos (modo estricto)
```

La prueba `test_eicar_file_on_disk_is_detected` aparecerá como **skipped** si tu antivirus
intercepta EICAR (es lo normal con Defender activo). La detección del hash EICAR se verifica
igualmente en memoria.

`tests/test_amsi_native.py` prueba la DLL en C++ de punta a punta con un banco de pruebas
(`amsi_harness.exe`) que la carga como lo haría Windows, sin registrarla en el sistema. Se
omite si no has compilado la DLL (`.\native\amsi\build.ps1`).

## Seguridad

- Solo se usa el archivo de prueba estándar **EICAR** (inofensivo). Nunca malware real.
- Las credenciales van en `.env` (ignorado por git); nunca en el código.

## Licencia

Mikael Antivirus es **software libre**: puedes usarlo, estudiarlo, modificarlo y compartirlo
según la [GNU General Public License v3.0 o posterior](LICENSE). Si distribuyes una versión
modificada, también debe ser libre y con la misma licencia.

- Componentes de terceros y sus licencias: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
- Privacidad: [PRIVACY.md](PRIVACY.md)
- Reportar vulnerabilidades: [SECURITY.md](SECURITY.md)
- Contribuir: [CONTRIBUTING.md](CONTRIBUTING.md)
- Firma de código: [CODE_SIGNING.md](CODE_SIGNING.md)
