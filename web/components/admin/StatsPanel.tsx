"use client";

import { useEffect, useState } from "react";

import { DailyChart } from "@/components/admin/DailyChart";
import { Alert, Panel, Section } from "@/components/admin/ui";
import { getTelemetry } from "@/lib/admin/firebase-admin";
import { computeStats, type TelemetryStats } from "@/lib/admin/stats";

export function StatsPanel() {
  const [stats, setStats] = useState<TelemetryStats | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getTelemetry(30)
      .then((reports) => setStats(computeStats(reports)))
      .catch(() => setError("No se pudo leer la telemetría. Comprueba que las reglas están publicadas."));
  }, []);

  if (error) return <Alert kind="error">{error}</Alert>;
  if (!stats) return <p className="text-ink-soft">Cargando estadísticas…</p>;

  const empty = stats.daily.every((d) => d.installs === 0);
  const topVersion = Math.max(1, ...stats.versions.map((v) => v.installs));

  return (
    <>
      <Section
        title="Últimos 7 días"
        description="Solo cuentan los equipos que activaron las estadísticas anónimas en la app."
      >
        <dl className="grid gap-4 sm:grid-cols-3">
          <Stat term="Instalaciones activas" value={stats.activeInstalls} />
          <Stat term="Escaneos realizados" value={stats.scans7d} />
          <Stat term="Amenazas detectadas" value={stats.threats7d} />
        </dl>
      </Section>

      {empty ? (
        <Panel>
          <p className="font-semibold">Aún no hay datos de uso</p>
          <p className="mt-1 text-ink-soft">
            Aparecerán cuando alguien active «Enviar estadísticas anónimas» en la configuración de
            la app. Cada equipo envía como mucho un informe al día.
          </p>
        </Panel>
      ) : (
        <div className="grid gap-6 lg:grid-cols-[2fr_1fr]">
          <Panel>
            <DailyChart data={stats.daily} />
          </Panel>
          <Panel>
            <h3 className="font-semibold">Versiones en uso</h3>
            <ul className="mt-4 space-y-3">
              {stats.versions.map((v) => (
                <li key={v.version}>
                  <div className="flex justify-between text-sm">
                    <span className="font-mono">{v.version}</span>
                    <span className="text-ink-soft">{v.installs}</span>
                  </div>
                  <div className="mt-1 h-2 rounded-r bg-paper">
                    <div
                      className="h-2 rounded-r bg-chart"
                      style={{ width: `${(v.installs / topVersion) * 100}%` }}
                    />
                  </div>
                </li>
              ))}
            </ul>
          </Panel>
        </div>
      )}
    </>
  );
}

function Stat({ term, value }: { term: string; value: number }) {
  return (
    <div className="rounded-[14px] border border-line bg-surface p-5">
      <dt className="text-sm text-ink-soft">{term}</dt>
      <dd className="mt-1 font-display text-4xl font-semibold tracking-tight">
        {value.toLocaleString("es")}
      </dd>
    </div>
  );
}
