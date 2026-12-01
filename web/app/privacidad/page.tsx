import type { Metadata } from "next";
import Link from "next/link";

import { SOURCE_URL } from "@/lib/site";

export const metadata: Metadata = {
  title: "Privacidad",
  description:
    "Qué datos envía Mikael Antivirus (casi ninguno), cuándo y cómo desactivarlo. Tus archivos nunca salen de tu equipo.",
};

// Misma información que PRIVACY.md (raíz del repositorio) y que el instalador
// (desktop/build/installer_info.txt). Si cambia una, hay que cambiar las tres.
const UPDATED = "1 de diciembre de 2026";

const TELEMETRY = [
  ["Identificador aleatorio de la instalación", "No se deriva de tu equipo ni de ti"],
  ["Versión de la app y de Windows", "Por ejemplo, 1.1.0 y Windows 10"],
  ["Versión del paquete de firmas", "Un número, por ejemplo 42"],
  ["Escaneos y amenazas de los últimos 7 días", "Solo los números"],
  ["Fecha y hora del envío", ""],
] as const;

const SERVICES = [
  {
    name: "Google Firebase",
    use: "Actualizaciones, estadísticas opcionales y mensajes de soporte",
    href: "https://firebase.google.com/support/privacy",
  },
  {
    name: "Vercel",
    use: "Alojamiento de esta web",
    href: "https://vercel.com/legal/privacy-policy",
  },
  {
    name: "GitHub",
    use: "Código fuente y reporte de fallos",
    href: "https://docs.github.com/site-policy/privacy-policies",
  },
] as const;

export default function PrivacyPage() {
  return (
    <div className="mx-auto max-w-6xl px-5 pt-14">
      <header className="max-w-2xl">
        <h1 className="text-4xl font-semibold tracking-tight sm:text-5xl">Privacidad</h1>
        <p className="mt-4 text-lg text-ink-soft">
          Mikael Antivirus analiza tus archivos en tu propio equipo. Aquí está todo lo que sale de
          él, cuándo y cómo desactivarlo.
        </p>
        <p className="mt-2 text-sm text-ink-soft">Última actualización: {UPDATED}.</p>
      </header>

      <div className="mt-12 max-w-3xl space-y-12">
        <section aria-labelledby="nunca">
          <h2 id="nunca" className="text-2xl font-semibold tracking-tight">
            Lo que Mikael nunca envía
          </h2>
          <ul className="mt-4 list-disc space-y-2 pl-5 text-ink-soft">
            <li>Tus archivos, ni siquiera los que detecta como amenaza.</li>
            <li>Rutas, nombres de archivo ni huellas (hashes) de tus archivos.</li>
            <li>
              Las páginas que visitas. La extensión de Chrome y Edge compara cada sitio con una
              lista que está en tu equipo y solo habla con la app instalada.
            </li>
            <li>El contenido de tus correos.</li>
            <li>
              Nada del inspector de red: solo lee la configuración de tu equipo y pregunta a tu
              propio router, dentro de tu red, qué puertos tiene abiertos. La lista de
              dispositivos se guarda solo en tu equipo.
            </li>
            <li>
              Las contraseñas que compruebas en Herramientas. Solo se envían a Have I Been Pwned
              los 5 primeros caracteres de su huella SHA-1 (de 40), que comparten cientos de
              contraseñas distintas; la comparación se hace en tu equipo y la contraseña no se
              guarda en ningún sitio.
            </li>
          </ul>
        </section>

        <section aria-labelledby="actualizaciones">
          <h2 id="actualizaciones" className="text-2xl font-semibold tracking-tight">
            Actualizaciones (activadas por defecto)
          </h2>
          <p className="mt-4 text-ink-soft">
            Cada pocas horas la app (y su servicio de protección de Windows) consulta a Google
            Firebase si hay firmas nuevas o una versión nueva del programa, y las descarga. No envía ningún dato tuyo, pero, como cualquier
            servidor, Google ve la dirección IP de tu conexión y la hora. Nosotros no guardamos ni
            recibimos esos registros.
          </p>
          <p className="mt-3 text-ink-soft">
            <strong className="text-ink">Para desactivarlas:</strong> Configuración →
            Actualizaciones y privacidad → desmarca «Buscar actualizaciones automáticamente».
            Mikael seguirá funcionando con las firmas que ya tiene, pero detectará peor las
            amenazas nuevas.
          </p>
        </section>

        <section aria-labelledby="estadisticas">
          <h2 id="estadisticas" className="text-2xl font-semibold tracking-tight">
            Estadísticas anónimas (desactivadas por defecto)
          </h2>
          <p className="mt-4 text-ink-soft">
            Solo si las activas en Configuración, una vez al día se envía exactamente esto:
          </p>
          <div className="mt-4 overflow-x-auto rounded-[14px] border border-line">
            <table className="w-full text-left text-sm">
              <thead className="bg-paper text-ink-soft">
                <tr>
                  <th scope="col" className="px-4 py-2 font-semibold">
                    Dato
                  </th>
                  <th scope="col" className="px-4 py-2 font-semibold">
                    Detalle
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line bg-surface">
                {TELEMETRY.map(([what, detail]) => (
                  <tr key={what}>
                    <td className="px-4 py-2">{what}</td>
                    <td className="px-4 py-2 text-ink-soft">{detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-3 text-ink-soft">
            Sirven para saber cuántas instalaciones hay y si las firmas llegan bien. Solo el
            administrador del proyecto puede leerlas.
          </p>
        </section>

        <section aria-labelledby="web">
          <h2 id="web" className="text-2xl font-semibold tracking-tight">
            Esta página web
          </h2>
          <ul className="mt-4 list-disc space-y-2 pl-5 text-ink-soft">
            <li>
              El{" "}
              <Link href="/soporte" className="prose-link">
                formulario de soporte
              </Link>{" "}
              guarda tu nombre, tu correo, el tema y el mensaje para poder responderte. Solo los lee
              el administrador. Si quieres que los borremos, pídelo desde el mismo formulario.
            </li>
            <li>El inspector de nombres de archivo funciona solo en tu navegador: no envía nada.</li>
            <li>
              La web está alojada en Vercel, que registra datos técnicos de cada visita (como la IP)
              según su propia política.
            </li>
            <li>No usamos cookies de seguimiento, analítica ni publicidad.</li>
          </ul>
        </section>

        <section aria-labelledby="terceros">
          <h2 id="terceros" className="text-2xl font-semibold tracking-tight">
            Servicios de terceros
          </h2>
          <ul className="mt-4 space-y-3">
            {SERVICES.map((s) => (
              <li key={s.name} className="text-ink-soft">
                <strong className="text-ink">{s.name}</strong>: {s.use}.{" "}
                <a href={s.href} className="prose-link">
                  Su política de privacidad
                </a>
                .
              </li>
            ))}
          </ul>
        </section>

        <section aria-labelledby="cambios">
          <h2 id="cambios" className="text-2xl font-semibold tracking-tight">
            Cambios y contacto
          </h2>
          <p className="mt-4 text-ink-soft">
            Si cambia lo que se envía, actualizaremos esta página y el texto del instalador antes de
            publicar la versión que lo cambie. Puedes comprobar todo lo anterior en el{" "}
            <a href={SOURCE_URL} className="prose-link">
              código fuente
            </a>
            . Para cualquier duda, escríbenos desde{" "}
            <Link href="/soporte" className="prose-link">
              Soporte
            </Link>
            .
          </p>
        </section>
      </div>
    </div>
  );
}
