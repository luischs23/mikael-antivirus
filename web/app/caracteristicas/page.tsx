import type { Metadata } from "next";

import { ButtonLink } from "@/components/Button";
import { Screenshot } from "@/components/Screenshot";

export const metadata: Metadata = {
  title: "Características",
  description:
    "Escaneo rápido y completo, protección en tiempo real, cuarentena cifrada y actualizaciones verificadas. Así funciona Mikael Antivirus.",
};

const SECTIONS = [
  {
    id: "escaneo",
    short: "Escaneo",
    title: "Escaneo rápido, completo o de lo que elijas",
    body: [
      "El escaneo rápido revisa en un minuto las carpetas por donde suele llegar el malware: Descargas, Escritorio, carpetas temporales y los programas que arrancan con Windows.",
      "El completo recorre todos tus discos. También puedes escanear una carpeta o un archivo concreto, y excluir lo que no quieras revisar, como tus juegos o tus copias de seguridad.",
      "Una barra de progreso te muestra cuánto falta, y puedes cancelar cuando quieras.",
    ],
  },
  {
    id: "tiempo-real",
    short: "Tiempo real",
    title: "Protección mientras usas el equipo",
    body: [
      "Mikael vigila tus carpetas más expuestas. Cuando llega un archivo nuevo, por ejemplo al terminar una descarga, lo analiza en cuanto se termina de escribir.",
      "También revisa los programas que se abren. Si uno es malicioso, lo cierra y lo aísla.",
      "Funciona desde la bandeja del sistema, junto al reloj, aunque cierres la ventana.",
    ],
  },
  {
    id: "cuarentena",
    short: "Cuarentena",
    title: "Una cuarentena que se puede deshacer",
    body: [
      "Lo que se aísla se guarda cifrado con AES-256: no se puede ejecutar ni abrir por accidente, y otros antivirus no lo vuelven a marcar.",
      "Si un archivo era seguro, lo restauras a su ubicación original con su fecha intacta. Si no, lo eliminas para siempre.",
      "Antes de borrar el original, Mikael comprueba que la copia cifrada está guardada. Si algo falla a mitad de camino, tu archivo queda donde estaba.",
    ],
  },
  {
    id: "actualizaciones",
    short: "Actualizaciones",
    title: "Actualizaciones que se verifican antes de instalarse",
    body: [
      "Mikael descarga firmas nuevas por HTTPS y, antes de usarlas, comprueba su tamaño, su huella SHA-256 y su firma digital. Si algo no coincide, conserva las firmas que ya tenía.",
      "Cada versión anterior se guarda, así que una actualización se puede deshacer.",
      "Sin internet, el antivirus sigue funcionando con las firmas que ya tiene.",
    ],
  },
];

export default function FeaturesPage() {
  return (
    <div className="mx-auto max-w-6xl px-5 pt-14">
      <header className="max-w-2xl">
        <h1 className="text-4xl font-semibold tracking-tight sm:text-5xl">Características</h1>
        <p className="mt-4 text-lg text-ink-soft">
          Todo lo que hace Mikael Antivirus, explicado sin tecnicismos.
        </p>
      </header>

      <nav aria-label="En esta página" className="mt-8 flex flex-wrap gap-x-6 gap-y-2 text-sm">
        {SECTIONS.map((s) => (
          <a key={s.id} href={`#${s.id}`} className="prose-link">
            {s.short}
          </a>
        ))}
      </nav>

      <div className="mt-6">
        {SECTIONS.map((section) => (
          <section
            key={section.id}
            id={section.id}
            className="grid scroll-mt-6 gap-6 border-t border-line py-12 lg:grid-cols-[1fr_1.4fr]"
          >
            <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">{section.title}</h2>
            <div className="max-w-2xl space-y-4 text-ink-soft">
              {section.body.map((paragraph) => (
                <p key={paragraph}>{paragraph}</p>
              ))}
            </div>
          </section>
        ))}
      </div>

      <section className="grid gap-8 border-t border-line py-12 md:grid-cols-2">
        <Screenshot
          src="/screenshots/panel-oscuro.png"
          alt="Panel principal de Mikael Antivirus en tema oscuro: protección activada, último escaneo, amenazas de la semana y archivos en cuarentena."
          caption="El panel principal muestra el estado de la protección de un vistazo."
        />
        <Screenshot
          src="/screenshots/cuarentena-oscuro.png"
          alt="Pantalla de cuarentena de Mikael Antivirus con un archivo aislado y los botones Restaurar, Verificar integridad y Eliminar definitivamente."
          caption="Desde Cuarentena puedes restaurar, verificar o eliminar cada archivo."
        />
      </section>

      <section className="flex flex-col gap-4 border-t border-line py-12 md:flex-row md:items-center md:justify-between">
        <p className="max-w-xl text-ink-soft">
          Mikael Antivirus complementa a Windows Defender: no hace falta desactivarlo.
        </p>
        <ButtonLink href="/descargar">Descargar para Windows</ButtonLink>
      </section>
    </div>
  );
}
