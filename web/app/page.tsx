import Link from "next/link";

import { ButtonLink } from "@/components/Button";
import { Inspector } from "@/components/Inspector";
import { Screenshot } from "@/components/Screenshot";

const ENGINES = [
  {
    title: "Huella digital",
    text: "Calcula el SHA-256 de cada archivo y lo compara con amenazas conocidas. Si coincide, es esa amenaza: se aísla sin dudas.",
  },
  {
    title: "Reglas YARA",
    text: "Patrones que reconocen familias de malware aunque el archivo cambie un poco, como un script que descarga y ejecuta código oculto.",
  },
  {
    title: "Heurística",
    text: "Suma indicios: nombres engañosos, ubicaciones de riesgo, ejecutables cifrados. Con 60 puntos te avisa, y tú decides qué hacer.",
  },
];

const PROMISES = [
  {
    term: "Tus archivos no salen de tu equipo",
    detail:
      "El análisis ocurre en tu ordenador. Mikael nunca sube tus archivos a ningún servidor, y escanea igual sin conexión.",
  },
  {
    term: "La cuarentena se puede deshacer",
    detail:
      "Lo que se aísla se guarda cifrado (AES-256) y no puede ejecutarse. Si era un falso positivo, lo restauras a su sitio con un clic.",
  },
  {
    term: "Las actualizaciones vienen firmadas",
    detail:
      "Antes de instalar firmas nuevas, Mikael comprueba su huella SHA-256 y su firma digital. Si algo no coincide, no instala nada.",
  },
  {
    term: "Sin estadísticas, salvo que tú quieras",
    detail:
      "La telemetría está apagada. Si la activas, solo envía cifras anónimas: cuántos escaneos y amenazas hubo en la semana.",
  },
];

export default function Home() {
  return (
    <>
      <section className="mx-auto grid max-w-6xl gap-12 px-5 pt-14 pb-20 lg:grid-cols-[1fr_1.05fr] lg:items-start lg:pt-20">
        <div className="max-w-xl lg:pt-6">
          <h1 className="text-[2.6rem] leading-[1.04] font-semibold tracking-[-0.025em] sm:text-6xl">
            Un antivirus que te explica lo que encuentra.
          </h1>
          <p className="mt-6 text-lg text-ink-soft sm:text-xl">
            Mikael Antivirus revisa tus archivos con firmas, reglas YARA y heurística, y en cada
            detección te dice qué vio y por qué. Es gratis para Windows y funciona sin conexión.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <ButtonLink href="/descargar">Descargar para Windows</ButtonLink>
            <ButtonLink href="#como-detecta" variant="secondary">
              Cómo detecta las amenazas
            </ButtonLink>
          </div>
        </div>
        <Inspector />
      </section>

      <section id="como-detecta" className="border-t border-line">
        <div className="mx-auto max-w-6xl px-5 py-20">
          <h2 className="max-w-2xl text-3xl font-semibold tracking-tight sm:text-4xl">
            Tres revisiones, de la más segura a la más intuitiva
          </h2>
          <p className="mt-4 max-w-2xl text-ink-soft">
            Cada archivo pasa por ellas en este orden. Si la primera ya lo reconoce, no hace falta
            seguir.
          </p>
          <ol className="mt-12 grid gap-10 md:grid-cols-3">
            {ENGINES.map((engine, index) => (
              <li key={engine.title} className="border-t-2 border-ink pt-5">
                <span className="font-display text-4xl font-semibold text-brand">{index + 1}</span>
                <h3 className="mt-2 text-xl font-semibold">{engine.title}</h3>
                <p className="mt-2 text-ink-soft">{engine.text}</p>
              </li>
            ))}
          </ol>
        </div>
      </section>

      <section className="border-t border-line">
        <div className="mx-auto max-w-6xl px-5 py-20">
          <div className="max-w-2xl">
            <h2 className="text-3xl font-semibold tracking-tight sm:text-4xl">
              La misma explicación, en tu escritorio
            </h2>
            <p className="mt-4 text-ink-soft">
              Cada resultado muestra qué motor lo detectó y el motivo. Lo malicioso se aísla
              solo; lo sospechoso espera a que lo revises.
            </p>
          </div>
          <div className="mt-10">
            <Screenshot
              src="/screenshots/escaneo-claro.png"
              alt="Pantalla de escaneo de Mikael Antivirus con dos resultados: factura_abril.pdf.exe marcado como sospechoso por doble extensión, e instalador_juego_crack.exe marcado como malicioso y aislado en cuarentena."
              caption="Resultado de un escaneo: un archivo sospechoso pendiente de revisión y otro malicioso ya en cuarentena."
            />
          </div>
        </div>
      </section>

      <section className="border-t border-line">
        <div className="mx-auto grid max-w-6xl gap-10 px-5 py-20 lg:grid-cols-[1fr_1.4fr]">
          <h2 className="text-3xl font-semibold tracking-tight sm:text-4xl">
            Lo que pasa con tus archivos
          </h2>
          <dl className="grid gap-8 sm:grid-cols-2">
            {PROMISES.map((item) => (
              <div key={item.term}>
                <dt className="font-semibold">{item.term}</dt>
                <dd className="mt-1.5 text-ink-soft">{item.detail}</dd>
              </div>
            ))}
          </dl>
        </div>
      </section>

      <section className="border-t border-line">
        <div className="mx-auto flex max-w-6xl flex-col gap-6 px-5 py-16 md:flex-row md:items-center md:justify-between">
          <div>
            <h2 className="text-2xl font-semibold tracking-tight">Pruébalo en tu equipo</h2>
            <p className="mt-2 text-ink-soft">
              Para Windows 10 y 11. ¿Dudas antes de instalar?{" "}
              <Link href="/soporte" className="prose-link">
                Lee las preguntas frecuentes
              </Link>
              .
            </p>
          </div>
          <ButtonLink href="/descargar">Descargar Mikael Antivirus</ButtonLink>
        </div>
      </section>
    </>
  );
}
