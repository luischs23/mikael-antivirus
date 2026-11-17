"use client";

import { useId, useState } from "react";

import {
  LOCATIONS,
  RTLO,
  THRESHOLD,
  analyzeName,
  revealHidden,
  type LocationId,
} from "@/lib/heuristics";

const SAMPLES: { name: string; location: LocationId }[] = [
  { name: "factura_abril.pdf.exe", location: "descargas" },
  { name: `foto_playa${RTLO}gpj.exe`, location: "descargas" },
  { name: "setup_drivers.exe", location: "temp" },
  { name: `contrato.docx${" ".repeat(14)}.scr`, location: "descargas" },
  { name: "informe_final.pdf", location: "documentos" },
];

/** Escala de la barra: el umbral queda a la mitad. */
const SCALE = THRESHOLD * 2;

export function Inspector() {
  const [name, setName] = useState(SAMPLES[0].name);
  const [location, setLocation] = useState<LocationId>(SAMPLES[0].location);
  const inputId = useId();
  const selectId = useId();
  const result = analyzeName(name, location);
  const suspicious = result.verdict === "sospechoso";
  const fill = Math.min(result.score / SCALE, 1) * 100;

  return (
    <section
      aria-labelledby="inspector-title"
      className="rounded-[14px] border border-line bg-surface"
    >
      <div className="border-b border-line px-5 py-4 sm:px-6">
        <h2 id="inspector-title" className="text-lg font-semibold">
          Inspector de nombres
        </h2>
        <p className="text-sm text-ink-soft">
          Elige un archivo y mira cómo lo puntúa la heurística de Mikael.
        </p>
      </div>

      <div className="px-5 py-5 sm:px-6" aria-live="polite">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <p className="min-w-0 font-mono text-xl leading-snug break-all sm:text-2xl">
            {name.trim() === "" ? "…" : name}
          </p>
          <span
            className={`shrink-0 rounded-full px-3 py-1 text-sm font-semibold ${
              suspicious ? "bg-warn-soft text-warn" : "bg-brand-soft text-brand-strong"
            }`}
          >
            {suspicious ? "Sospechoso" : "Limpio"}
          </span>
        </div>
        {result.hasRtlo && (
          <p className="mt-2 text-sm text-ink-soft">
            Nombre real:{" "}
            <code className="font-mono text-ink">{revealHidden(name)}</code>. Lo que parece
            una foto .jpg es un programa .exe.
          </p>
        )}

        <div className="mt-5">
          <div className="relative h-3 rounded-full bg-paper">
            <div
              className={`h-3 rounded-full transition-[width] duration-500 ease-out ${
                suspicious ? "bg-warn-fill" : "bg-brand"
              }`}
              style={{ width: `${fill}%` }}
            />
            <div
              className="absolute -top-1 h-5 w-0.5 bg-ink"
              style={{ left: "50%" }}
              aria-hidden="true"
            />
          </div>
          <p className="mt-2 text-sm text-ink-soft">
            <span className="font-semibold text-ink">{result.score} puntos.</span> A partir de{" "}
            {THRESHOLD} se marca como sospechoso; por debajo, un indicio aislado no basta.
          </p>
        </div>

        <ul className="mt-4 space-y-2">
          {result.findings.length === 0 && (
            <li className="text-ink-soft">Ningún indicio: el nombre no esconde trucos conocidos.</li>
          )}
          {result.findings.map((finding) => (
            <li key={finding.id} className="flex gap-3">
              <span className="w-11 shrink-0 text-right font-mono font-semibold">
                +{finding.points}
              </span>
              <span>{finding.reason}</span>
            </li>
          ))}
        </ul>
      </div>

      <div className="space-y-4 border-t border-line px-5 py-5 sm:px-6">
        <fieldset>
          <legend className="text-sm font-semibold">Ejemplos reales de engaños</legend>
          <div className="mt-2 flex flex-wrap gap-2">
            {SAMPLES.map((sample) => {
              const active = sample.name === name && sample.location === location;
              return (
                <button
                  key={sample.name}
                  type="button"
                  aria-pressed={active}
                  onClick={() => {
                    setName(sample.name);
                    setLocation(sample.location);
                  }}
                  className={`max-w-full truncate rounded-md border px-2.5 py-1 font-mono text-sm ${
                    active
                      ? "border-brand bg-brand-soft text-ink"
                      : "border-line text-ink-soft hover:border-ink-soft"
                  }`}
                >
                  {sample.name.replace(/ {2,}/g, " … ")}
                </button>
              );
            })}
          </div>
        </fieldset>

        <div className="grid gap-3 sm:grid-cols-[3fr_2fr]">
          <div>
            <label htmlFor={inputId} className="text-sm font-semibold">
              Prueba otro nombre
            </label>
            <input
              id={inputId}
              value={name}
              onChange={(e) => setName(e.target.value)}
              spellCheck={false}
              autoComplete="off"
              maxLength={120}
              className="mt-1 w-full rounded-md border border-line bg-paper px-3 py-2 font-mono"
            />
          </div>
          <div>
            <label htmlFor={selectId} className="text-sm font-semibold">
              Dónde está
            </label>
            <select
              id={selectId}
              value={location}
              onChange={(e) => setLocation(e.target.value as LocationId)}
              className="mt-1 w-full rounded-md border border-line bg-paper px-3 py-2"
            >
              {LOCATIONS.map((loc) => (
                <option key={loc.id} value={loc.id}>
                  {loc.label}
                </option>
              ))}
            </select>
          </div>
        </div>
        <p className="text-sm text-ink-soft">
          Esto es solo una parte: la app también revisa el contenido de cada archivo, lo compara
          con firmas de amenazas conocidas y con reglas YARA.
        </p>
      </div>
    </section>
  );
}
