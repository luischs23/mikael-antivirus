"use client";

import { useEffect, useId, useState } from "react";

import { Alert, Field, Panel, Progress, Section, formatDateTime, inputClass } from "@/components/admin/ui";
import { Button } from "@/components/Button";
import {
  getPublishedPackage,
  publishPackage,
  uploadFile,
  type PublishedPackage,
} from "@/lib/admin/firebase-admin";
import { sha256OfFile } from "@/lib/admin/hashing";
import {
  checkPackage,
  packageFileName,
  parseManifest,
  type PackageManifest,
} from "@/lib/admin/publishing";
import { verifyPackageSignature, type SignatureCheck } from "@/lib/admin/signature";
import { formatBytes } from "@/lib/format";

const PUBLIC_KEY = process.env.NEXT_PUBLIC_UPDATE_PUBLIC_KEY ?? "";

type Step =
  | { kind: "idle" }
  | { kind: "uploading"; progress: number }
  | { kind: "done"; version: number }
  | { kind: "error"; message: string };

export function SignaturesPanel() {
  const [published, setPublished] = useState<PublishedPackage | null | undefined>(undefined);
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

  async function loadPublished() {
    try {
      setPublished(await getPublishedPackage());
      setLoadError(null);
    } catch {
      setLoadError("No se pudo leer el paquete publicado.");
    }
  }

  useEffect(() => {
    let cancelled = false;
    getPublishedPackage()
      .then((p) => !cancelled && setPublished(p))
      .catch(() => !cancelled && setLoadError("No se pudo leer el paquete publicado."));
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

  const parsed = manifestText.trim() ? parseManifest(manifestText) : null;
  const manifest: PackageManifest | null = parsed && !("error" in parsed) ? parsed : null;

  // Verificar la firma digital en cuanto hay manifiesto (si se configuró la clave pública).
  const signatureKey =
    manifest?.signature && PUBLIC_KEY ? `${manifest.sha256}:${manifest.signature}` : null;
  useEffect(() => {
    if (!signatureKey) return;
    const [sha, sig] = signatureKey.split(":");
    let cancelled = false;
    verifyPackageSignature(PUBLIC_KEY, sha, sig).then((result) => {
      if (!cancelled) setChecked({ key: signatureKey, result });
    });
    return () => {
      cancelled = true;
    };
  }, [signatureKey]);
  const signature: SignatureCheck | null =
    signatureKey && checked?.key === signatureKey ? checked.result : null;

  const errors =
    file && fileSha && manifest && published !== undefined
      ? checkPackage({
          fileName: file.name,
          fileSize: file.size,
          fileSha256: fileSha,
          manifest,
          currentVersion: published?.version ?? null,
          requireSignature: PUBLIC_KEY !== "",
        })
      : [];
  if (signature === "invalid") {
    errors.push("La firma digital no es válida para este paquete: la app lo rechazaría.");
  }
  const ready =
    file !== null && fileSha !== null && manifest !== null && errors.length === 0 && step.kind !== "uploading";

  async function publish() {
    if (!ready || !file || !manifest) return;
    const ok = window.confirm(
      `¿Publicar la versión ${manifest.version} de las firmas? Todos los equipos la instalarán ` +
        "en su próxima búsqueda de actualizaciones.",
    );
    if (!ok) return;
    try {
      setStep({ kind: "uploading", progress: 0 });
      const url = await uploadFile(
        `signatures/${packageFileName(manifest.version)}`,
        file,
        "application/vnd.sqlite3",
        (progress) => setStep({ kind: "uploading", progress }),
      );
      await publishPackage(manifest, url, notes);
      setStep({ kind: "done", version: manifest.version });
      setFile(null);
      setFileSha(null);
      setManifestText("");
      setNotes("");
      await loadPublished();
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

  return (
    <>
      <Section title="Paquete publicado" description="Lo que descargan ahora los equipos al buscar actualizaciones.">
        <Panel>
          {loadError && <Alert kind="error">{loadError}</Alert>}
          {published === undefined && !loadError && <p className="text-ink-soft">Cargando…</p>}
          {published === null && <p className="text-ink-soft">Todavía no hay ningún paquete publicado.</p>}
          {published && (
            <dl className="grid gap-4 sm:grid-cols-4">
              <Item term="Versión" value={String(published.version)} />
              <Item
                term="Contenido"
                value={
                  published.signatureCount !== null
                    ? `${published.signatureCount} firmas, ${published.ruleCount ?? 0} reglas`
                    : "—"
                }
              />
              <Item term="Firma digital" value={published.signed ? "Firmado" : "Sin firmar"} />
              <Item term="Publicado" value={formatDateTime(published.publishedAt)} />
            </dl>
          )}
        </Panel>
      </Section>

      <Section
        title="Publicar un paquete nuevo"
        description={
          <>
            Crea el paquete en tu equipo con{" "}
            <code className="font-mono text-sm">
              python main.py signatures build-package signatures-N.db --version N --sign-key …
            </code>{" "}
            y súbelo aquí junto con el texto que imprime el comando.
          </>
        }
      >
        <Panel className="space-y-6">
          <Field label="1. Archivo del paquete (.db)" htmlFor={`${id}-file`}>
            <input
              id={`${id}-file`}
              type="file"
              accept=".db"
              onChange={(e) => chooseFile(e.target.files?.[0] ?? null)}
              className="block w-full text-sm file:mr-4 file:rounded-md file:border file:border-line file:bg-paper file:px-3 file:py-1.5 file:font-semibold"
            />
          </Field>
          {file && (
            <div className="space-y-2">
              {fileSha === null ? (
                <Progress label="Calculando SHA-256" value={hashProgress} />
              ) : (
                <p className="text-sm text-ink-soft">
                  {file.name}, {formatBytes(file.size)}. SHA-256:{" "}
                  <code className="font-mono break-all text-ink">{fileSha}</code>
                </p>
              )}
            </div>
          )}

          <Field
            label="2. Salida de build-package"
            htmlFor={`${id}-manifest`}
            hint="Pega todo lo que imprimió el comando; se toma el bloque JSON."
          >
            <textarea
              id={`${id}-manifest`}
              rows={7}
              value={manifestText}
              onChange={(e) => setManifestText(e.target.value)}
              spellCheck={false}
              className={`${inputClass} font-mono text-sm`}
            />
          </Field>
          {parsed && "error" in parsed && <Alert kind="error">{parsed.error}</Alert>}
          {manifest && (
            <p className="text-sm text-ink-soft">
              Versión <strong className="text-ink">{manifest.version}</strong>
              {manifest.signatureCount !== null && `, ${manifest.signatureCount} firmas`}
              {manifest.ruleCount !== null && `, ${manifest.ruleCount} reglas YARA`}.{" "}
              {!manifest.signature
                ? "Sin firma digital."
                : !PUBLIC_KEY
                  ? "Firmado (configura NEXT_PUBLIC_UPDATE_PUBLIC_KEY para verificar la firma aquí)."
                  : signature === "valid"
                    ? "Firma digital verificada."
                    : signature === "unsupported"
                      ? "Este navegador no puede verificar la firma; la app la verificará al instalar."
                      : signature === null
                        ? "Verificando la firma…"
                        : ""}
            </p>
          )}

          <Field label="3. Notas (opcional)" htmlFor={`${id}-notes`} hint="Por ejemplo, qué amenazas añade esta versión.">
            <input
              id={`${id}-notes`}
              maxLength={500}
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
            <Alert kind="ok">
              Publicada la versión {step.version}. Los equipos la instalarán en su próxima búsqueda
              de actualizaciones (cada 6 horas, o al pulsar «Buscar actualizaciones»).
            </Alert>
          )}
          {step.kind === "error" && <Alert kind="error">{step.message}</Alert>}

          <Button type="button" onClick={publish} disabled={!ready}>
            {step.kind === "uploading" ? "Publicando…" : "Publicar paquete"}
          </Button>
        </Panel>
      </Section>
    </>
  );
}

function Item({ term, value }: { term: string; value: string }) {
  return (
    <div>
      <dt className="text-sm text-ink-soft">{term}</dt>
      <dd className="mt-0.5 font-semibold">{value}</dd>
    </div>
  );
}
