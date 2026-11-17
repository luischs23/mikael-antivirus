"use client";

import { useEffect, useId, useState } from "react";

import { Alert, Field, Panel, Progress, Section, formatDateTime, inputClass } from "@/components/admin/ui";
import { Button } from "@/components/Button";
import {
  getReleases,
  publishRelease,
  uploadFile,
  type PublishedRelease,
} from "@/lib/admin/firebase-admin";
import { sha256OfFile } from "@/lib/admin/hashing";
import { checkRelease, installerFileName } from "@/lib/admin/publishing";
import { formatBytes } from "@/lib/format";

type Step =
  | { kind: "idle" }
  | { kind: "hashing"; progress: number }
  | { kind: "uploading"; progress: number }
  | { kind: "done"; version: string }
  | { kind: "error"; message: string };

export function ReleasesPanel() {
  const [releases, setReleases] = useState<{
    latest: PublishedRelease | null;
    history: PublishedRelease[];
  } | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [version, setVersion] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [notes, setNotes] = useState("");
  const [step, setStep] = useState<Step>({ kind: "idle" });
  const id = useId();

  async function load() {
    try {
      setReleases(await getReleases());
      setLoadError(null);
    } catch {
      setLoadError("No se pudieron leer las versiones publicadas.");
    }
  }

  useEffect(() => {
    let cancelled = false;
    getReleases()
      .then((r) => !cancelled && setReleases(r))
      .catch(() => !cancelled && setLoadError("No se pudieron leer las versiones publicadas."));
    return () => {
      cancelled = true; // si se cambia de página antes de que llegue la respuesta
    };
  }, []);

  const errors =
    file && releases
      ? checkRelease({
          version,
          fileName: file.name,
          fileSize: file.size,
          notes,
          currentVersion: releases.latest?.version ?? null,
        })
      : [];
  const busy = step.kind === "hashing" || step.kind === "uploading";
  const ready = file !== null && releases !== null && version.trim() !== "" && errors.length === 0 && !busy;

  async function publish() {
    if (!ready || !file) return;
    const v = version.trim();
    if (!window.confirm(`¿Publicar Mikael Antivirus ${v}? Aparecerá en la página de descarga.`)) return;
    try {
      setStep({ kind: "hashing", progress: 0 });
      const sha256 = await sha256OfFile(file, (progress) => setStep({ kind: "hashing", progress }));
      setStep({ kind: "uploading", progress: 0 });
      const url = await uploadFile(
        `installers/${installerFileName(v)}`,
        file,
        "application/vnd.microsoft.portable-executable",
        (progress) => setStep({ kind: "uploading", progress }),
      );
      await publishRelease({ version: v, url, sha256, size: file.size, notes });
      setStep({ kind: "done", version: v });
      setVersion("");
      setFile(null);
      setNotes("");
      await load();
    } catch (error) {
      const denied = error instanceof Error && /permission|unauthorized/i.test(error.message);
      setStep({
        kind: "error",
        message: denied
          ? "Firebase rechazó la publicación. Comprueba que tu cuenta está en admins/ y que las reglas están publicadas."
          : "No se pudo publicar. Revisa tu conexión e inténtalo de nuevo.",
      });
    }
  }

  const latest = releases?.latest ?? null;

  return (
    <>
      <Section title="Versión en la página de descarga">
        <Panel>
          {loadError && <Alert kind="error">{loadError}</Alert>}
          {!releases && !loadError && <p className="text-ink-soft">Cargando…</p>}
          {releases && !latest && <p className="text-ink-soft">Todavía no hay ninguna versión publicada.</p>}
          {latest && (
            <div className="space-y-3">
              <p className="text-xl font-semibold">Mikael Antivirus {latest.version}</p>
              <p className="text-sm text-ink-soft">
                {formatBytes(latest.size)}, publicada el {formatDateTime(latest.publishedAt)}.
              </p>
              <p className="text-sm">
                SHA-256: <code className="font-mono break-all text-ink-soft">{latest.sha256}</code>
              </p>
            </div>
          )}
        </Panel>
      </Section>

      <Section
        title="Publicar una versión nueva"
        description="El instalador se sube a Storage y la página de descarga lo muestra en alrededor de un minuto."
      >
        <Panel className="space-y-6">
          <div className="grid gap-6 sm:grid-cols-[12rem_1fr]">
            <Field label="Versión" htmlFor={`${id}-version`} hint="Formato 1.2.3">
              <input
                id={`${id}-version`}
                value={version}
                onChange={(e) => setVersion(e.target.value)}
                placeholder={latest ? `mayor que ${latest.version}` : "0.1.0"}
                className={`${inputClass} font-mono`}
              />
            </Field>
            <Field label="Instalador (.exe)" htmlFor={`${id}-file`}>
              <input
                id={`${id}-file`}
                type="file"
                accept=".exe"
                onChange={(e) => {
                  setFile(e.target.files?.[0] ?? null);
                  setStep({ kind: "idle" });
                }}
                className="block w-full text-sm file:mr-4 file:rounded-md file:border file:border-line file:bg-paper file:px-3 file:py-1.5 file:font-semibold"
              />
            </Field>
          </div>
          {file && (
            <p className="text-sm text-ink-soft">
              {file.name}, {formatBytes(file.size)}. Se publicará como{" "}
              <code className="font-mono text-ink">
                {installerFileName(version.trim() || "X.Y.Z")}
              </code>
              .
            </p>
          )}
          <Field label="Notas de la versión (opcional)" htmlFor={`${id}-notes`}>
            <textarea
              id={`${id}-notes`}
              rows={3}
              maxLength={1000}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              className={inputClass}
            />
          </Field>

          {errors.length > 0 && (
            <Alert kind="error">
              <ul className="list-disc space-y-1 pl-5">
                {errors.map((e) => (
                  <li key={e}>{e}</li>
                ))}
              </ul>
            </Alert>
          )}
          {step.kind === "hashing" && <Progress label="Calculando SHA-256" value={step.progress} />}
          {step.kind === "uploading" && <Progress label="Subiendo a Storage" value={step.progress} />}
          {step.kind === "done" && (
            <Alert kind="ok">Publicada la versión {step.version}. La página de descarga ya la muestra.</Alert>
          )}
          {step.kind === "error" && <Alert kind="error">{step.message}</Alert>}

          <Button type="button" onClick={publish} disabled={!ready}>
            {busy ? "Publicando…" : "Publicar versión"}
          </Button>
        </Panel>
      </Section>

      {releases && releases.history.length > 0 && (
        <Section title="Historial">
          <div className="overflow-x-auto rounded-[14px] border border-line">
            <table className="w-full text-left text-sm">
              <thead className="bg-paper text-ink-soft">
                <tr>
                  <th className="px-4 py-2 font-semibold">Versión</th>
                  <th className="px-4 py-2 font-semibold">Publicada</th>
                  <th className="px-4 py-2 font-semibold">Tamaño</th>
                  <th className="px-4 py-2 font-semibold">SHA-256</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line bg-surface">
                {releases.history.map((r) => (
                  <tr key={r.version}>
                    <td className="px-4 py-2 font-semibold">{r.version}</td>
                    <td className="px-4 py-2 whitespace-nowrap">{formatDateTime(r.publishedAt)}</td>
                    <td className="px-4 py-2 whitespace-nowrap">{formatBytes(r.size)}</td>
                    <td className="max-w-xs truncate px-4 py-2 font-mono" title={r.sha256}>
                      {r.sha256}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      )}
    </>
  );
}
