/**
 * Reglas de nombre y ubicación de la heurística de Mikael Antivirus.
 *
 * Es una traducción fiel de `desktop/engine/heuristics.py` (mismos puntos, mismo
 * umbral) para que el inspector de la web razone igual que la app. La app real además
 * analiza el CONTENIDO del archivo (estructura PE, entropía), usa firmas SHA-256 y
 * reglas YARA; eso no se puede hacer solo con un nombre.
 */

export const THRESHOLD = 60;
export const RTLO = "‮";
const MIN_PADDING_SPACES = 5;

const EXECUTABLE_EXTENSIONS = new Set([
  ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".dll", ".cpl", ".msi",
  ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".ps1", ".jar", ".lnk",
]);

const DECOY_EXTENSIONS = new Set([
  ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf",
  ".csv", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".avi",
  ".mkv", ".wav", ".zip", ".rar",
]);

export type LocationId =
  | "descargas"
  | "documentos"
  | "temp"
  | "inicio"
  | "publica"
  | "papelera";

export interface FolderLocation {
  id: LocationId;
  label: string;
  points: number;
  reason: string;
}

export const LOCATIONS: readonly FolderLocation[] = [
  { id: "descargas", label: "Descargas", points: 0, reason: "" },
  { id: "documentos", label: "Documentos", points: 0, reason: "" },
  {
    id: "temp",
    label: "Carpeta temporal (%TEMP%)",
    points: 25,
    reason: "Ejecutable en la carpeta temporal, donde suelen caer los programas que se descargan solos",
  },
  {
    id: "inicio",
    label: "Inicio de Windows",
    points: 35,
    reason: "Ejecutable en la carpeta de inicio: se abriría cada vez que enciendes el equipo",
  },
  {
    id: "publica",
    label: "Carpeta Pública",
    points: 25,
    reason: "Ejecutable en la carpeta Pública, compartida por todos los usuarios",
  },
  {
    id: "papelera",
    label: "Papelera",
    points: 30,
    reason: "Ejecutable escondido dentro de la Papelera",
  },
];

export interface Finding {
  id: string;
  points: number;
  reason: string;
}

export interface Analysis {
  name: string;
  extension: string;
  isExecutable: boolean;
  hasRtlo: boolean;
  findings: Finding[];
  score: number;
  verdict: "limpio" | "sospechoso";
}

/** Igual que `os.path.splitext` de Python: separa la última extensión. */
export function splitExtension(name: string): [string, string] {
  const dot = name.lastIndexOf(".");
  const sep = Math.max(name.lastIndexOf("/"), name.lastIndexOf("\\"));
  if (dot <= sep + 1) return [name, ""];
  // Un nombre que solo empieza por puntos (".config") no tiene extensión.
  if (/^\.+$/.test(name.slice(sep + 1, dot + 1))) return [name, ""];
  return [name.slice(0, dot), name.slice(dot)];
}

/** Texto visible para mostrar un nombre con RTLO sin que el navegador lo invierta. */
export function revealHidden(name: string): string {
  return name.replaceAll(RTLO, "[RTLO]");
}

export function analyzeName(name: string, location: LocationId = "descargas"): Analysis {
  const lowered = name.toLowerCase();
  const [stem, ext] = splitExtension(lowered);
  const isExecutable = EXECUTABLE_EXTENSIONS.has(ext);
  const hasRtlo = name.includes(RTLO);
  const findings: Finding[] = [];

  if (hasRtlo) {
    findings.push({
      id: "Name.RightToLeftOverride",
      points: 70,
      reason: "El nombre contiene un carácter invisible que invierte el texto: lo que ves no es lo que es",
    });
  }
  if (isExecutable) {
    const inner = splitExtension(stem.trimEnd())[1];
    if (DECOY_EXTENSIONS.has(inner)) {
      findings.push({
        id: "Name.DoubleExtension",
        points: 60,
        reason: `Doble extensión: parece ${inner} pero en realidad es ${ext}`,
      });
    }
    if (stem.endsWith(" ".repeat(MIN_PADDING_SPACES))) {
      findings.push({
        id: "Name.PaddedExtension",
        points: 40,
        reason: "Muchos espacios antes de la extensión para empujarla fuera de la vista",
      });
    }
    const place = LOCATIONS.find((l) => l.id === location);
    if (place && place.points > 0) {
      findings.push({ id: `Location.${place.id}`, points: place.points, reason: place.reason });
    }
  }

  const score = findings.reduce((total, f) => total + f.points, 0);
  return {
    name,
    extension: ext,
    isExecutable,
    hasRtlo,
    findings,
    score,
    verdict: score >= THRESHOLD ? "sospechoso" : "limpio",
  };
}
