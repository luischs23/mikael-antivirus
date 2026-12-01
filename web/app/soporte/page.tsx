import type { Metadata } from "next";
import Link from "next/link";

import { ContactForm } from "@/components/ContactForm";
import { SOURCE_URL } from "@/lib/site";

export const metadata: Metadata = {
  title: "Soporte",
  description:
    "Preguntas frecuentes sobre Mikael Antivirus: falsos positivos, cuarentena, privacidad y Windows Defender. Y un formulario para escribirnos.",
};

const FAQ: { q: string; a: React.ReactNode }[] = [
  {
    q: "¿Es gratis?",
    a: "Sí. Mikael Antivirus es gratuito y no muestra publicidad.",
  },
  {
    q: "¿Reemplaza a Windows Defender?",
    a: "No. Mikael Antivirus funciona junto a Windows Defender y no hace falta desactivarlo. Su fuerte es explicarte cada detección y darte el control de la cuarentena.",
  },
  {
    q: "¿Por qué marcó un archivo que yo sé que es seguro?",
    a: "La heurística suma indicios. Un programa legítimo puede tener alguno, por ejemplo un instalador en la carpeta temporal. Los archivos sospechosos nunca se aíslan solos: revisa el motivo en la app y decide. Si crees que es un error, escríbenos con el nombre de la detección.",
  },
  {
    q: "¿Cómo recupero un archivo de la cuarentena?",
    a: "Abre Cuarentena, selecciona el archivo y elige Restaurar. Vuelve a su carpeta original con su fecha intacta. Si ya existe otro archivo con ese nombre, puedes restaurarlo en otra carpeta.",
  },
  {
    q: "¿Necesita internet?",
    a: "No para analizar: todo ocurre en tu equipo. La conexión solo se usa para descargar firmas nuevas, y si no hay internet sigue funcionando con las que ya tiene.",
  },
  {
    q: "¿Qué datos envía?",
    a: (
      <>
        Tus archivos, rutas y datos personales nunca salen de tu equipo. Para buscar
        actualizaciones, la app consulta a Firebase sin enviar datos tuyos (se puede desactivar).
        Si activas las estadísticas anónimas, una vez al día envía la versión de la app y de
        Windows y cuántos escaneos y amenazas hubo en la semana. Todos los detalles están en la{" "}
        <Link href="/privacidad" className="prose-link">
          política de privacidad
        </Link>
        .
      </>
    ),
  },
  {
    q: "¿Es código abierto?",
    a: (
      <>
        Sí. Mikael Antivirus es software libre con licencia GPL-3.0: cualquiera puede revisar
        exactamente qué hace en tu equipo. El{" "}
        <a href={SOURCE_URL} className="prose-link">
          código fuente está en GitHub
        </a>
        .
      </>
    ),
  },
  {
    q: "¿Cómo sé que el instalador no fue modificado?",
    a: (
      <>
        Compara su huella SHA-256 con la publicada en la{" "}
        <Link href="/descargar#verificar" className="prose-link">
          página de descarga
        </Link>
        . Si coinciden, es el original.
      </>
    ),
  },
];

export default function SupportPage() {
  return (
    <div className="mx-auto max-w-6xl px-5 pt-14">
      <header className="max-w-2xl">
        <h1 className="text-4xl font-semibold tracking-tight sm:text-5xl">Soporte</h1>
        <p className="mt-4 text-lg text-ink-soft">
          Respuestas a las dudas más comunes. Si no encuentras la tuya, escríbenos.
        </p>
      </header>

      <section aria-labelledby="faq" className="mt-12">
        <h2 id="faq" className="sr-only">
          Preguntas frecuentes
        </h2>
        <div className="divide-y divide-line border-y border-line">
          {FAQ.map((item) => (
            <details key={item.q} className="group py-1">
              <summary className="flex cursor-pointer list-none items-center justify-between gap-4 py-4 font-display text-lg font-semibold [&::-webkit-details-marker]:hidden">
                {item.q}
                <span
                  aria-hidden="true"
                  className="text-2xl leading-none text-brand transition-transform group-open:rotate-45"
                >
                  +
                </span>
              </summary>
              <div className="max-w-3xl pb-5 text-ink-soft">{item.a}</div>
            </details>
          ))}
        </div>
      </section>

      <section aria-labelledby="contacto" className="mt-20 grid gap-10 lg:grid-cols-[1fr_1.5fr]">
        <div>
          <h2 id="contacto" className="text-3xl font-semibold tracking-tight">
            Escríbenos
          </h2>
          <p className="mt-3 text-ink-soft">
            Para problemas, falsos positivos o ideas. Usamos tu correo solo para responderte.
          </p>
        </div>
        <ContactForm />
      </section>
    </div>
  );
}
