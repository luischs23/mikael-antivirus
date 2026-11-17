import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";

import { CopyButton } from "@/components/CopyButton";
import type { Release } from "@/lib/firestore";
import { formatBytes, formatDate } from "@/lib/format";
import { getLatestRelease } from "@/lib/releases";
import { REQUIREMENTS } from "@/lib/site";

export const metadata: Metadata = {
  title: "Descargar",
  description:
    "Descarga Mikael Antivirus para Windows 10 y 11, y comprueba con su huella SHA-256 que el instalador es el original.",
};

export default function DownloadPage() {
  return (
    <div className="mx-auto max-w-6xl px-5 pt-14">
      <header className="max-w-2xl">
        <h1 className="text-4xl font-semibold tracking-tight sm:text-5xl">Descargar</h1>
        <p className="mt-4 text-lg text-ink-soft">
          Mikael Antivirus es gratuito. Descarga el instalador y, antes de abrirlo, comprueba que
          es el original.
        </p>
      </header>

      <Suspense fallback={<ReleaseSkeleton />}>
        <LatestRelease />
      </Suspense>

      <div className="mt-16 grid gap-12 lg:grid-cols-2">
        {/* min-w-0: sin él, el <pre> del comando ensancha la columna y la página
            se desborda en móvil (los hijos de un grid tienen min-width: auto). */}
        <section aria-labelledby="verificar" className="min-w-0">
          <h2 id="verificar" className="text-2xl font-semibold tracking-tight">
            Comprueba el instalador antes de abrirlo
          </h2>
          <p className="mt-3 text-ink-soft">
            La huella SHA-256 cambia por completo si se modifica un solo byte del archivo. Si
            coincide con la de esta página, tienes el instalador original.
          </p>
          <ol className="mt-6 space-y-5">
            <Step n={1}>Descarga el instalador y abre PowerShell en tu carpeta de Descargas.</Step>
            <Step n={2}>
              Ejecuta este comando:
              <pre className="mt-2 overflow-x-auto rounded-md border border-line bg-surface p-3 font-mono text-sm">
                Get-FileHash .\MikaelAntivirus-*.exe -Algorithm SHA256
              </pre>
            </Step>
            <Step n={3}>
              Compara el resultado con la huella publicada arriba. Si no es igual, no lo abras y{" "}
              <Link href="/soporte" className="prose-link">
                avísanos
              </Link>
              .
            </Step>
          </ol>
        </section>

        <section aria-labelledby="requisitos" className="min-w-0 space-y-10">
          <div>
            <h2 id="requisitos" className="text-2xl font-semibold tracking-tight">
              Requisitos
            </h2>
            <ul className="mt-4 list-disc space-y-1.5 pl-5 text-ink-soft marker:text-brand">
              {REQUIREMENTS.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          </div>
          <div>
            <h2 className="text-2xl font-semibold tracking-tight">Si Windows muestra un aviso</h2>
            <p className="mt-3 text-ink-soft">
              Windows SmartScreen puede advertir que el instalador es de un editor poco conocido.
              Si la huella SHA-256 coincide, elige <strong className="text-ink">Más información</strong>{" "}
              y después <strong className="text-ink">Ejecutar de todas formas</strong>.
            </p>
          </div>
          <div>
            <h2 className="text-2xl font-semibold tracking-tight">¿Ya tienes otro antivirus?</h2>
            <p className="mt-3 text-ink-soft">
              Puedes seguir usando Windows Defender: Mikael Antivirus lo complementa.
            </p>
          </div>
        </section>
      </div>
    </div>
  );
}

function Step({ n, children }: { n: number; children: React.ReactNode }) {
  return (
    <li className="flex gap-4">
      <span className="font-display text-2xl leading-none font-semibold text-brand">{n}</span>
      <div className="min-w-0 flex-1">{children}</div>
    </li>
  );
}

async function LatestRelease() {
  const release = await getLatestRelease();
  return release ? <ReleaseCard release={release} /> : <NoRelease />;
}

function ReleaseCard({ release }: { release: Release }) {
  const date = formatDate(release.publishedAt);
  return (
    <section
      aria-labelledby="version"
      className="mt-10 rounded-[14px] border border-line bg-surface p-6 sm:p-8"
    >
      <div className="flex flex-col gap-6 md:flex-row md:items-center md:justify-between">
        <div>
          <h2 id="version" className="text-2xl font-semibold tracking-tight">
            Mikael Antivirus {release.version}
          </h2>
          <p className="mt-1 text-ink-soft">
            Instalador para Windows, {formatBytes(release.size)}
            {date ? `. Publicado el ${date}.` : "."}
          </p>
        </div>
        <a
          href={release.url}
          className="inline-flex items-center justify-center rounded-md border border-brand bg-brand px-6 py-3 font-semibold text-on-brand hover:border-brand-strong hover:bg-brand-strong"
        >
          Descargar instalador
        </a>
      </div>
      <div className="mt-6 border-t border-line pt-5">
        <p className="text-sm font-semibold">Huella SHA-256</p>
        <div className="mt-2 flex items-start gap-3">
          <code className="min-w-0 flex-1 font-mono text-sm break-all text-ink-soft">
            {release.sha256}
          </code>
          <CopyButton text={release.sha256} />
        </div>
      </div>
      {release.notes && <p className="mt-5 text-ink-soft">{release.notes}</p>}
    </section>
  );
}

function NoRelease() {
  return (
    <section className="mt-10 rounded-[14px] border border-dashed border-line p-6 sm:p-8">
      <h2 className="text-2xl font-semibold tracking-tight">El instalador aún no está publicado</h2>
      <p className="mt-2 max-w-2xl text-ink-soft">
        Estamos preparando la primera versión. Cuando esté lista aparecerá aquí, junto con su
        huella SHA-256 para que puedas comprobarla.
      </p>
    </section>
  );
}

function ReleaseSkeleton() {
  return (
    <div className="mt-10 h-48 rounded-[14px] border border-line bg-surface" aria-hidden="true" />
  );
}
