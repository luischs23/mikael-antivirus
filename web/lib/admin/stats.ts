/**
 * Estadísticas de la telemetría opcional.
 *
 * Cada instalación con la telemetría activada envía como mucho un informe al día, con
 * sus cifras de los últimos 7 días. Para no contar dos veces, los totales usan SOLO el
 * informe más reciente de cada instalación.
 */

export interface TelemetryReport {
  installId: string;
  appVersion: string;
  signaturesVersion: number;
  scans7d: number;
  threats7d: number;
  sentAt: Date;
}

export interface DailyPoint {
  day: string; // AAAA-MM-DD (UTC)
  installs: number;
}

export interface TelemetryStats {
  activeInstalls: number; // instalaciones con algún informe en los últimos 7 días
  scans7d: number;
  threats7d: number;
  versions: { version: string; installs: number }[];
  daily: DailyPoint[]; // últimos `days` días, incluidos los que no tienen datos
}

const DAY_MS = 24 * 60 * 60 * 1000;

function dayKey(date: Date): string {
  return date.toISOString().slice(0, 10);
}

export function computeStats(
  reports: TelemetryReport[],
  now: Date = new Date(),
  days = 30,
): TelemetryStats {
  const weekAgo = now.getTime() - 7 * DAY_MS;
  const latest = new Map<string, TelemetryReport>();
  for (const r of reports) {
    if (r.sentAt.getTime() < weekAgo || r.sentAt.getTime() > now.getTime()) continue;
    const previous = latest.get(r.installId);
    if (!previous || r.sentAt > previous.sentAt) latest.set(r.installId, r);
  }

  const versionCount = new Map<string, number>();
  let scans = 0;
  let threats = 0;
  for (const r of latest.values()) {
    scans += r.scans7d;
    threats += r.threats7d;
    versionCount.set(r.appVersion, (versionCount.get(r.appVersion) ?? 0) + 1);
  }

  const perDay = new Map<string, Set<string>>();
  for (const r of reports) perDay.set(dayKey(r.sentAt), (perDay.get(dayKey(r.sentAt)) ?? new Set()).add(r.installId));
  const daily: DailyPoint[] = [];
  for (let i = days - 1; i >= 0; i -= 1) {
    const day = dayKey(new Date(now.getTime() - i * DAY_MS));
    daily.push({ day, installs: perDay.get(day)?.size ?? 0 });
  }

  return {
    activeInstalls: latest.size,
    scans7d: scans,
    threats7d: threats,
    versions: [...versionCount.entries()]
      .map(([version, installs]) => ({ version, installs }))
      .sort((a, b) => b.installs - a.installs || b.version.localeCompare(a.version)),
    daily,
  };
}
