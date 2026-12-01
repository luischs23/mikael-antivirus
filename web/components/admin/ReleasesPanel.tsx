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
import {
  checkRelease,
  checkReleaseManifest,
  installerFileName,
  parseReleaseManifest,
  type ReleaseManifest,
} from "@/lib/admin/publishing";
import { verifyReleaseSignature, type SignatureCheck } from "@/lib/admin/signature";
import { formatBytes } from "@/lib/format";

const PUBLIC_KEY = process.env.NEXT_PUBLIC_UPDATE_PUBLIC_KEY ?? "";

type Step =
  | { kind: "idle" }
  | { kind: "uploading"; progress: number }
  | { kind: "done"; version: string }
  | { kind: "error"; message: string };

export function ReleasesPanel() {
  const [releases, setReleases] = useState<{
    latest: PublishedRelease | null;
    history: PublishedRelease[];
  } | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [hashProgress, setHashProgress] = useState(0);
  const [fileSha, setFileSha] = useState<string | null>(null);
  const [manifestText, setManifestText] = useState("");
  const [notes, setNotes] = useState("");
  // Resultado de la verificación junto con la firma a la que corresponde: así nunca se
  // muestra el resultado de una firma anterior.
  const [checked, setChecked] = useState<{ key: string; result: SignatureCheck } | null>(null);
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

  async function chooseFile(next: File | null) {
    setFile(next);
    setFileSha(null);
    setStep({ kind: "idle" });
    if (!next) return;
    setHashProgress(0);
    setFileSha(await sha256OfFile(next, setHashProgress));
  }

  const parsed = manifestText.trim() ? parseReleaseManifest(manifestText) : null;
  const manifest: ReleaseManifest | null = parsed && !("error" in parsed) ? parsed : null;

  // Verificar la firma en cuanto hay manifiesto (si se configuró la clave pública).
  const signatureKey =
    manifest && PUBLIC_KEY
      ? JSON.stringify([manifest.version, manifest.sha256, manifest.size, manifest.signature])
      : null;
  useEffect(() => {
    if (!signatureKey) return;
    const [version, sha256, size, sig] = JSON.parse(signatureKey) as [string, string, number, string];
    let cancelled = false;
    verifyReleaseSignature(PUBLIC_KEY, { version, sha256, size }, sig).then((result) => {
      if (!cancelled) setChecked({ key: signatureKey, result });
    });
    return () => {
      cancelled = true;
    };
  }, [signatureKey]);
  const signature: SignatureCheck | null =
    signatureKey && checked?.key === signatureKey ? checked.result : null;

  const errors: string[] = [];
  if (file && manifest && releases) {
    errors.push(
      ...checkRelease({
        version: manifest.version,
        fileName: file.name,
        fileSize: file.size,
        notes,
        currentVersion: releases.latest?.version ?? null,
      }),
    );
    if (fileSha)
      errors.push(
        ...checkReleaseManifest({
          version: manifest.version,
          fileSize: file.size,
          fileSha256: fileSha,
          manifest,
        }),
      );
  }
  if (signature === "invalid") {
    errors.push("La firma digital no es válida para este instalador: la app lo rechazaría.");
  }
  const busy = step.kind === "uploading";
  const ready =
    file !== null &&
    fileSha !== null &&
    manifest !== null &&
    releases !== null &&
    errors.length === 0 &&
    (signature !== null || !PUBLIC_KEY) && // esperar a que termine la verificación
    !busy;

  async function publish() {
    if (!ready || !file || !manifest) return;
    const v = manifest.version;
    if (
      !window.confirm(
        `¿Publicar Mikael Antivirus ${v}? Aparecerá en la página de descarga y las apps instaladas se ofrecerán a actualizarse.`,
      )
    )
      return;
    try {
      setStep({ kind: "uploading", progress: 0 });
      const url = await uploadFile(
        `installers/${installerFileName(v)}`,
        file,
        "application/vnd.microsoft.portable-executable",
        (progress) => setStep({ kind: "uploading", progress }),
      );
      await publishRelease({
        version: v,
        url,
        sha256: manifest.sha256,
        size: manifest.size,
        notes,
        signature: manifest.signature,
      });
      setStep({ kind: "done", version: v });
      setFile(null);
      setFileSha(null);
      setManifestText("");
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
        description="El instalador se sube a Storage. La página de descarga lo muestra en alrededor de un minuto y las apps instaladas ofrecen actualizarse."
      >
        <Panel className="space-y-6">
          <Field
            label="1. Instalador (.exe)"
            htmlFor={`${id}-file`}
            hint="El definitivo: si lo firmó SignPath, el ya firmado."
          >
            <input
              id={`${id}-file`}
              type="file"
              accept=".exe"
              onChange={(e) => chooseFile(e.target.files?.[0] ?? null)}
              className="block w-full text-sm file:mr-4 file:rounded-md file:border file:border-line file:bg-paper file:px-3 file:py-1.5 file:font-semibold"
            />
          </Field>
          {file && !fileSha && <Progress label="Calculando SHA-256" value={hashProgress} />}
          {file && fileSha && (
            <p className="text-sm text-ink-soft">
              {file.name}, {formatBytes(file.size)}. SHA-256:{" "}
              <code className="font-mono break-all text-ink">{fileSha}</code>
            </p>
          )}

          <Field
            label="2. Salida de release sign"
            htmlFor={`${id}-manifest`}
            hint="python main.py release sign <instalador> --sign-key <clave privada>. Pega todo lo que imprimió."
          >
            <textarea
              id={`${id}-manifest`}
              rows={6}
              value={manifestText}
              onChange={(e) => setManifestText(e.target.value)}
              spellCheck={false}
              className={`${inputClass} font-mono text-sm`}
            />
          </Field>
          {parsed && "error" in parsed && <Alert kind="error">{parsed.error}</Alert>}
          {manifest && (
            <p className="text-sm text-ink-soft">
              Versión <strong className="text-ink">{manifest.version}</strong>, se publicará como{" "}
              <code className="font-mono text-ink">{installerFileName(manifest.version)}</code>.{" "}
              {!PUBLIC_KEY
                ? "Configura NEXT_PUBLIC_UPDATE_PUBLIC_KEY para verificar la firma aquí; la app la verificará igualmente."
                : signature === "valid"
                  ? "Firma digital verificada."
                  : signature === "unsupported"
                    ? "Este navegador no puede verificar la firma; la app la verificará al actualizarse."
                    : signature === null
                      ? "Verificando la firma…"
                      : ""}
            </p>
          )}

          <Field
            label="3. Notas de la versión (opcional)"
            htmlFor={`${id}-notes`}
            hint="Las ve el usuario al actualizar."
          >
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
