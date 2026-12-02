# Política de privacidad

*Última actualización: 1 de diciembre de 2026.*

Mikael Antivirus analiza tus archivos **en tu propio equipo**. Esta política explica qué
datos salen de él, cuándo y cómo desactivarlo. La misma información aparece en la página
web (sección Privacidad) y en el instalador, antes de instalar.

## Lo que Mikael NUNCA envía

- Tus archivos, ni siquiera los que detecta como amenaza.
- Rutas, nombres de archivo ni hashes de tus archivos.
- Las direcciones web que visitas. La extensión de Chrome y Edge compara cada sitio con
  una lista que está **en tu equipo** y habla solo con la app instalada.
- El contenido de tus correos.
- Nada del **inspector de red**: solo lee la configuración de tu equipo y pregunta a tu
  propio router (dentro de tu red local) qué puertos tiene abiertos. La lista de
  dispositivos de tu red se guarda solo en tu equipo.
- Las contraseñas que compruebas en **Herramientas**. Solo se envían a Have I Been Pwned los
  5 primeros caracteres de su huella SHA-1 (de 40), que comparten cientos de contraseñas
  distintas; la comparación se hace en tu equipo y la contraseña no se guarda en ningún
  sitio.
- Nada de la pantalla **Privacidad**: qué programas usaron la cámara o el micrófono se lee
  del registro de tu Windows, y la búsqueda de datos sensibles en tus documentos se hace
  en tu equipo. Los datos encontrados (tarjetas, cédulas, contraseñas…) no se guardan ni
  se muestran completos.

## Aplicación de escritorio

### Actualizaciones (activadas por defecto)

Cada pocas horas, la app (y su servicio de protección de Windows, que tiene su propia base
de firmas) consulta a **Google Firebase** (Firestore y Cloud Storage) si
hay firmas nuevas o una versión nueva del programa, y las descarga. Para hacerlo no envía
ningún dato tuyo. Como cualquier servidor, Google ve la dirección IP desde la que se
conecta tu equipo y la hora. Mikael no guarda ni recibe esos registros.

**Cómo desactivarlo:** Configuración → Actualizaciones y privacidad → desmarca "Buscar
actualizaciones automáticamente". Sin actualizaciones, Mikael sigue funcionando con las
firmas que ya tiene, pero detectará peor las amenazas nuevas.

### Estadísticas anónimas (desactivadas por defecto)

Solo si las activas, una vez al día se envía a Firebase exactamente esto:

| Dato | Ejemplo |
|---|---|
| Identificador aleatorio de la instalación (no se deriva de tu equipo ni de ti) | `3f9c…` (32 caracteres) |
| Versión de la app y de Windows | `1.1.0`, `Windows 10` |
| Versión del paquete de firmas | `42` |
| Escaneos y amenazas de los últimos 7 días (solo los números) | `5`, `0` |
| Fecha y hora del envío | |

Sirven para saber cuántas instalaciones hay y si las firmas llegan bien. Solo el
administrador del proyecto puede leerlas. Se desactivan desmarcando la casilla en
Configuración.

## Página web

- **Formulario de soporte:** guarda en Firebase el nombre, el correo, el tema y el mensaje
  que escribes, para poder responderte. Solo los lee el administrador. Para borrarlos,
  pídelo desde el mismo formulario.
- **Inspector de nombres de archivo:** funciona solo en tu navegador; no envía nada.
- **Alojamiento:** la web está alojada en **Vercel**, que registra datos técnicos de cada
  visita (como la IP) según su propia política de privacidad.
- La web no usa cookies de seguimiento, ni analítica, ni publicidad.

## Servicios de terceros

| Servicio | Para qué | Política |
|---|---|---|
| Google Firebase | Actualizaciones, estadísticas opcionales y mensajes de soporte | <https://firebase.google.com/support/privacy> |
| Vercel | Alojamiento de la web | <https://vercel.com/legal/privacy-policy> |
| GitHub | Código fuente y reporte de fallos | <https://docs.github.com/site-policy/privacy-policies> |

## Cambios en esta política

Si cambia lo que se envía, se actualizará este documento, la página web y el texto del
instalador antes de publicar la versión que lo cambie.

## Contacto

Escribe desde la página de soporte de la web o abre un issue en
<https://github.com/luischs23/mikael-antivirus>.
