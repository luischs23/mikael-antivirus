# Política de seguridad

Mikael Antivirus se ejecuta con acceso a todos tus archivos, así que tomamos en serio
cualquier fallo de seguridad.

## Cómo reportar una vulnerabilidad

**No abras un issue público.** Usa el reporte privado de GitHub:

1. Entra en la pestaña **Security** del repositorio.
2. Pulsa **Report a vulnerability**.
3. Describe el problema, la versión afectada y, si puedes, los pasos para reproducirlo.

Recibirás una primera respuesta en un plazo de 7 días. Cuando el arreglo esté publicado,
el reporte se hará público y, si quieres, aparecerás en los agradecimientos.

## Qué nos interesa especialmente

- Formas de saltarse la verificación de las actualizaciones (firma Ed25519 de los paquetes
  de firmas y de los instaladores).
- Escapar de la cuarentena o restaurar archivos sin permiso.
- Ejecución de código a través de archivos analizados (YARA, análisis de ejecutables,
  correos, el proveedor AMSI o el puente de la extensión del navegador).
- Fallos en las reglas de Firebase (`firebase/*.rules`) o en el panel de administración.

## Fuera de alcance

- **Falsos positivos o malware no detectado.** No son vulnerabilidades: repórtalos desde
  la página de soporte de la web, o con un issue normal si no contienen archivos maliciosos.
- Ataques que ya requieren permisos de administrador en el equipo.

## Versiones con soporte

Solo la última versión publicada recibe arreglos de seguridad. La app se actualiza sola
(ver Configuración → Actualizaciones).
