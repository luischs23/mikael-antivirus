"use client";

import { useState } from "react";

import type { DailyPoint } from "@/lib/admin/stats";

/**
 * Barras de una sola serie: instalaciones activas por día.
 * - Una serie: sin leyenda (el título la nombra), color `--chart` validado.
 * - Barras finas con 2 px de separación, extremo superior redondeado, base en el eje.
 * - Tooltip al pasar el ratón o al enfocar con el teclado; tabla equivalente debajo.
 */
const BAR = 18;
const GAP = 2;
const HEIGHT = 160;
const RADIUS = 4;

function niceMax(value: number): number {
  if (value <= 4) return 4;
  const step = 10 ** Math.floor(Math.log10(value));
  return Math.ceil(value / step) * step;
}

function label(day: string, opts: Intl.DateTimeFormatOptions) {
  return new Date(`${day}T12:00:00Z`).toLocaleDateString("es", { timeZone: "UTC", ...opts });
}

/** Barra con solo las esquinas superiores redondeadas (la base queda sobre el eje). */
function barPath(x: number, y: number, w: number, h: number): string {
  const r = Math.min(RADIUS, h, w / 2);
  return `M${x},${y + h} V${y + r} Q${x},${y} ${x + r},${y} H${x + w - r} Q${x + w},${y} ${x + w},${y + r} V${y + h} Z`;
}

export function DailyChart({ data }: { data: DailyPoint[] }) {
  const [active, setActive] = useState<number | null>(null);
  const max = niceMax(Math.max(0, ...data.map((d) => d.installs)));
  const width = data.length * (BAR + GAP);
  const point = active !== null ? data[active] : null;

  return (
    <figure>
      <figcaption className="font-semibold">Instalaciones activas por día (últimos 30 días)</figcaption>
      <div className="relative mt-4 flex gap-3">
        <div className="flex flex-col justify-between pb-6 text-right text-xs text-ink-soft" aria-hidden="true">
          <span>{max}</span>
          <span>0</span>
        </div>
        <div className="relative min-w-0 flex-1">
          <svg
            viewBox={`0 0 ${width} ${HEIGHT}`}
            preserveAspectRatio="none"
            className="h-40 w-full overflow-visible"
            role="img"
            aria-label="Gráfico de barras de instalaciones activas por día. Los valores están en la tabla de abajo."
            onMouseLeave={() => setActive(null)}
          >
            <line x1={0} x2={width} y1={0.5} y2={0.5} stroke="var(--line)" strokeWidth={1} vectorEffect="non-scaling-stroke" />
            <line x1={0} x2={width} y1={HEIGHT - 0.5} y2={HEIGHT - 0.5} stroke="var(--ink-soft)" strokeWidth={1} vectorEffect="non-scaling-stroke" />
            {data.map((d, i) => {
              const h = (d.installs / max) * HEIGHT;
              const x = i * (BAR + GAP);
              return (
                <g key={d.day}>
                  {h > 0 && (
                    <path
                      d={barPath(x, HEIGHT - h, BAR, h)}
                      fill="var(--chart)"
                      opacity={active === null || active === i ? 1 : 0.45}
                    />
                  )}
                  {/* Zona de interacción más grande que la barra (toda la columna). */}
                  <rect
                    x={x - GAP / 2}
                    y={0}
                    width={BAR + GAP}
                    height={HEIGHT}
                    fill="transparent"
                    tabIndex={0}
                    aria-label={`${label(d.day, { day: "numeric", month: "long" })}: ${d.installs} instalaciones`}
                    onMouseEnter={() => setActive(i)}
                    onFocus={() => setActive(i)}
                    onBlur={() => setActive(null)}
                    className="outline-none"
                  />
                </g>
              );
            })}
          </svg>
          {point && active !== null && (
            <div
              className="pointer-events-none absolute -top-2 z-10 -translate-x-1/2 -translate-y-full rounded-md border border-line bg-surface px-3 py-1.5 text-sm whitespace-nowrap shadow-sm"
              style={{ left: `${((active + 0.5) / data.length) * 100}%` }}
            >
              <span className="text-ink-soft">{label(point.day, { weekday: "short", day: "numeric", month: "short" })}</span>{" "}
              <strong>{point.installs}</strong>
            </div>
          )}
          <div className="mt-1.5 flex justify-between text-xs text-ink-soft" aria-hidden="true">
            <span>{label(data[0].day, { day: "numeric", month: "short" })}</span>
            <span>{label(data[data.length - 1].day, { day: "numeric", month: "short" })}</span>
          </div>
        </div>
      </div>
      <details className="mt-4">
        <summary className="cursor-pointer text-sm text-ink-soft">Ver como tabla</summary>
        <table className="mt-2 text-sm">
          <thead>
            <tr className="text-ink-soft">
              <th className="pr-6 text-left font-semibold">Día</th>
              <th className="text-right font-semibold">Instalaciones</th>
            </tr>
          </thead>
          <tbody>
            {data.map((d) => (
              <tr key={d.day}>
                <td className="pr-6">{label(d.day, { day: "numeric", month: "short" })}</td>
                <td className="text-right font-mono">{d.installs}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>
    </figure>
  );
}
