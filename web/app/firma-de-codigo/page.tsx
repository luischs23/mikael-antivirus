import type { Metadata } from "next";
import Link from "next/link";

import { CODE_SIGNING_ACTIVE, SOURCE_URL } from "@/lib/site";

export const metadata: Metadata = {
  title: "Code signing policy",
  description:
    "Política de firma de código de Mikael Antivirus: qué se firma, quién lo aprueba y cómo se verifica cada actualización.",
};

const TEAM_URL = "https://github.com/luischs23";

export default function CodeSigningPage() {
  return (
    <div className="mx-auto max-w-6xl px-5 pt-14">
      <header className="max-w-2xl">
        <h1 className="text-4xl font-semibold tracking-tight sm:text-5xl">Code signing policy</h1>
        <p className="mt-4 text-lg text-ink-soft">
          Política de firma de código: qué archivos se firman, quién lo aprueba y cómo puedes
          comprobar que un instalador es el original.
        </p>
      </header>

      <div className="mt-12 max-w-3xl space-y-12">
        <section
          aria-labelledby="estado"
          className="rounded-[14px] border border-line bg-surface p-6"
        >
          <h2 id="estado" className="text-xl font-semibold tracking-tight">
            Estado
          </h2>
          {CODE_SIGNING_ACTIVE ? (
            <p className="mt-3 text-ink-soft">
              Free code signing provided by{" "}
              <a href="https://about.signpath.io/" className="prose-link">
                SignPath.io
              </a>
              , certificate by{" "}
              <a href="https://signpath.org/" className="prose-link">
                SignPath Foundation
              </a>
              .
            </p>
          ) : (
            <p className="mt-3 text-ink-soft">
              Hemos solicitado la firma de código gratuita de SignPath Foundation para proyectos de
              código abierto. Mientras tanto, el instalador se publica sin firma Authenticode y
              Windows SmartScreen puede mostrar un aviso. Comprueba su huella SHA-256 en la{" "}
              <Link href="/descargar#verificar" className="prose-link">
                página de descarga
              </Link>
              .
            </p>
          )}
        </section>

        <section aria-labelledby="que">
          <h2 id="que" className="text-2xl font-semibold tracking-tight">
            Qué se firma
          </h2>
          <p className="mt-4 text-ink-soft">
            Solo los archivos que compila este proyecto, a partir del{" "}
            <a href={SOURCE_URL} className="prose-link">
              código público
            </a>{" "}
            y en los servidores de GitHub Actions, nunca desde un equipo personal:
          </p>
          <ul className="mt-3 list-disc space-y-1 pl-5 text-ink-soft">
            <li>
              <code className="font-mono text-sm">MikaelAntivirus.exe</code>,{" "}
              <code className="font-mono text-sm">mikael-cli.exe</code> y{" "}
              <code className="font-mono text-sm">mikael-web-host.exe</code>
            </li>
            <li>
              <code className="font-mono text-sm">MikaelAmsi.dll</code> (64 y 32 bits)
            </li>
            <li>El instalador</li>
          </ul>
          <p className="mt-3 text-ink-soft">
            Las bibliotecas de terceros (Python, Qt y otras) se incluyen tal cual, sin volver a
            firmarlas.
          </p>
        </section>

        <section aria-labelledby="equipo">
          <h2 id="equipo" className="text-2xl font-semibold tracking-tight">
            Equipo y funciones
          </h2>
          <ul className="mt-4 space-y-2 text-ink-soft">
            <li>
              <strong className="text-ink">Autores (committers) y revisores:</strong>{" "}
              <a href={TEAM_URL} className="prose-link">
                luischs23
              </a>
            </li>
            <li>
              <strong className="text-ink">Aprobadores (approvers):</strong>{" "}
              <a href={TEAM_URL} className="prose-link">
                luischs23
              </a>
            </li>
          </ul>
          <ul className="mt-4 list-disc space-y-1 pl-5 text-ink-soft">
            <li>Todos los miembros usan autenticación en dos pasos en GitHub y en SignPath.</li>
            <li>Cada cambio de alguien de fuera del equipo se revisa antes de unirse.</li>
            <li>Cada versión firmada la aprueba a mano un aprobador.</li>
          </ul>
        </section>

        <section aria-labelledby="privacidad">
          <h2 id="privacidad" className="text-2xl font-semibold tracking-tight">
            Privacidad
          </h2>
          <p className="mt-4 text-ink-soft">
            Mikael Antivirus solo se conecta a internet para buscar actualizaciones (se pueden
            desactivar) y, si las activas, para enviar estadísticas anónimas. Todo está explicado en
            la{" "}
            <Link href="/privacidad" className="prose-link">
              política de privacidad
            </Link>{" "}
            y se muestra durante la instalación.
          </p>
        </section>

        <section aria-labelledby="actualizaciones">
          <h2 id="actualizaciones" className="text-2xl font-semibold tracking-tight">
            Verificación de las actualizaciones
          </h2>
          <p className="mt-4 text-ink-soft">
            Además de la firma de Windows, cada versión publicada lleva una firma digital Ed25519
            que la app comprueba antes de instalarla. Esa firma cubre el número de versión, la
            huella SHA-256 y el tamaño del instalador: nadie puede cambiar el archivo ni hacer pasar
            una versión vieja por una nueva. La clave privada nunca está en GitHub ni en la nube.
          </p>
        </section>
      </div>
    </div>
  );
}
