/**
 * Validaciones para publicar paquetes de firmas y versiones de la app.
 *
 * Las reglas de Firestore/Storage vuelven a comprobar lo importante; aquí se valida
 * antes para dar mensajes claros y no subir archivos que luego serían rechazados.
 */

const SHA256 = /^[0-9a-f]{64}$/;
export const MAX_PACKAGE_BYTES = 50 * 1024 * 1024;
export const MAX_INSTALLER_BYTES = 300 * 1024 * 1024;

// ---------------------------------------------------------------- manifiesto de build-package

export interface PackageManifest {
  version: number;
  sha256: string;
  size: number;
  signature: string | null;
  signatureCount: number | null;
  ruleCount: number | null;
}

/** Lee el JSON que imprime `python main.py signatures build-package`. */
export function parseManifest(text: string): PackageManifest | { error: string } {
  let data: unknown;
  try {
    // El comando imprime texto antes del JSON: se toma desde la primera llave.
    const start = text.indexOf("{");
    data = JSON.parse(start >= 0 ? text.slice(start) : text);
  } catch {
    return { error: "No es un JSON válido. Pega la salida completa de build-package." };
  }
  if (typeof data !== "object" || data === null) return { error: "El JSON está vacío." };
  const m = data as Record<string, unknown>;
  if (!Number.isInteger(m.version) || (m.version as number) <= 0)
    return { error: "Falta el número de versión (version)." };
  if (typeof m.sha256 !== "string" || !SHA256.test(m.sha256))
    return { error: "Falta el SHA-256 o no es válido (sha256)." };
  if (!Number.isInteger(m.size) || (m.size as number) <= 0)
    return { error: "Falta el tamaño (size)." };
  const count = (v: unknown) => (Number.isInteger(v) && (v as number) >= 0 ? (v as number) : null);
  return {
    version: m.version as number,
    sha256: m.sha256,
    size: m.size as number,
    signature: typeof m.signature === "string" && m.signature !== "" ? m.signature : null,
    signatureCount: count(m.signature_count),
    ruleCount: count(m.rule_count),
  };
}

export function packageFileName(version: number): string {
  return `signatures-${version}.db`;
}

export interface PackageCheck {
  fileName: string;
  fileSize: number;
  fileSha256: string;
  manifest: PackageManifest;
  currentVersion: number | null;
  requireSignature: boolean;
}

/** Comprueba que el archivo elegido es exactamente el del manifiesto. */
export function checkPackage(c: PackageCheck): string[] {
  const errors: string[] = [];
  if (c.fileSize > MAX_PACKAGE_BYTES) errors.push("El paquete supera los 50 MB permitidos.");
  if (c.fileSize !== c.manifest.size)
    errors.push("El tamaño del archivo no coincide con el del manifiesto: ¿es otro paquete?");
  if (c.fileSha256 !== c.manifest.sha256)
    errors.push("El SHA-256 del archivo no coincide con el del manifiesto: ¿es otro paquete?");
  if (c.currentVersion !== null && c.manifest.version <= c.currentVersion)
    errors.push(
      `La versión ${c.manifest.version} no es mayor que la publicada (${c.currentVersion}). ` +
        "Crea el paquete con un número de versión nuevo.",
    );
  if (c.requireSignature && !c.manifest.signature)
    errors.push(
      "El paquete no está firmado y la app solo instala paquetes firmados. " +
        "Créalo con --sign-key.",
    );
  return errors;
}

// ---------------------------------------------------------------- versiones de la app

const SEMVER = /^(\d+)\.(\d+)\.(\d+)$/;

export function parseVersion(version: string): [number, number, number] | null {
  const match = SEMVER.exec(version.trim());
  return match ? [Number(match[1]), Number(match[2]), Number(match[3])] : null;
}

export function compareVersions(a: string, b: string): number {
  const va = parseVersion(a);
  const vb = parseVersion(b);
  if (!va || !vb) throw new Error("Versión inválida");
  for (let i = 0; i < 3; i += 1) {
    if (va[i] !== vb[i]) return va[i] - vb[i];
  }
  return 0;
}

export function installerFileName(version: string): string {
  return `MikaelAntivirus-${version.trim()}.exe`;
}

export function checkRelease(input: {
  version: string;
  fileName: string;
  fileSize: number;
  notes: string;
  currentVersion: string | null;
}): string[] {
  const errors: string[] = [];
  const version = input.version.trim();
  if (!parseVersion(version)) {
    errors.push("Escribe la versión con el formato 1.2.3.");
  } else if (input.currentVersion && compareVersions(version, input.currentVersion) <= 0) {
    errors.push(`La versión debe ser mayor que la publicada (${input.currentVersion}).`);
  }
  if (!input.fileName.toLowerCase().endsWith(".exe")) errors.push("Elige el instalador .exe.");
  if (input.fileSize <= 0) errors.push("El archivo está vacío.");
  if (input.fileSize > MAX_INSTALLER_BYTES) errors.push("El instalador supera los 300 MB.");
  if (input.notes.length > 1000) errors.push("Las notas superan los 1000 caracteres.");
  return errors;
}

// ---------------------------------------------------------------- manifiesto de release sign

export interface ReleaseManifest {
  version: string;
  sha256: string;
  size: number;
  signature: string;
}

/** Lee el JSON que imprime `python main.py release sign`. */
export function parseReleaseManifest(text: string): ReleaseManifest | { error: string } {
  let data: unknown;
  try {
    const start = text.indexOf("{"); // el comando imprime texto antes del JSON
    data = JSON.parse(start >= 0 ? text.slice(start) : text);
  } catch {
    return { error: "No es un JSON válido. Pega la salida completa de release sign." };
  }
  if (typeof data !== "object" || data === null) return { error: "El JSON está vacío." };
  const m = data as Record<string, unknown>;
  if (typeof m.version !== "string" || !parseVersion(m.version))
    return { error: "Falta la versión (version) o no tiene el formato 1.2.3." };
  if (typeof m.sha256 !== "string" || !SHA256.test(m.sha256))
    return { error: "Falta el SHA-256 o no es válido (sha256)." };
  if (!Number.isInteger(m.size) || (m.size as number) <= 0)
    return { error: "Falta el tamaño (size)." };
  if (typeof m.signature !== "string" || m.signature.trim() === "")
    return { error: "Falta la firma (signature). Firma el instalador con release sign." };
  return {
    version: m.version.trim(),
    sha256: m.sha256,
    size: m.size as number,
    signature: m.signature.trim(),
  };
}

/** Comprueba que el instalador elegido es exactamente el que se firmó. */
export function checkReleaseManifest(c: {
  version: string;
  fileSize: number;
  fileSha256: string;
  manifest: ReleaseManifest;
}): string[] {
  const errors: string[] = [];
  if (c.manifest.version !== c.version.trim())
    errors.push(`La firma es de la versión ${c.manifest.version}, no de la ${c.version.trim()}.`);
  if (c.fileSize !== c.manifest.size)
    errors.push("El tamaño del instalador no coincide con el firmado: ¿es otro archivo?");
  if (c.fileSha256 !== c.manifest.sha256)
    errors.push(
      "El SHA-256 del instalador no coincide con el firmado: ¿es otro archivo? " +
        "Si lo firmaste con SignPath después, vuelve a ejecutar release sign con el firmado.",
    );
  return errors;
}
