/**
 * Lectura de documentos públicos de Firestore por su API REST (sin el SDK).
 *
 * Los datos públicos (la versión del instalador) se leen en el servidor durante el
 * renderizado. No hace falta cargar el SDK de Firebase en el navegador para eso.
 */

type FirestoreValue = Record<string, unknown>;

export function decodeValue(value: FirestoreValue): unknown {
  if ("stringValue" in value) return value.stringValue;
  if ("integerValue" in value) return Number(value.integerValue); // llega como texto
  if ("doubleValue" in value) return Number(value.doubleValue);
  if ("booleanValue" in value) return Boolean(value.booleanValue);
  if ("timestampValue" in value) return value.timestampValue;
  if ("nullValue" in value) return null;
  if ("mapValue" in value) {
    const fields = (value.mapValue as { fields?: Record<string, FirestoreValue> }).fields ?? {};
    return decodeFields(fields);
  }
  if ("arrayValue" in value) {
    const values = (value.arrayValue as { values?: FirestoreValue[] }).values ?? [];
    return values.map(decodeValue);
  }
  return null;
}

export function decodeFields(fields: Record<string, FirestoreValue>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, decodeValue(v)]));
}

export function documentUrl(projectId: string, path: string): string {
  const project = encodeURIComponent(projectId);
  const doc = path.split("/").map(encodeURIComponent).join("/");
  return `https://firestore.googleapis.com/v1/projects/${project}/databases/(default)/documents/${doc}`;
}

export interface Release {
  version: string;
  url: string;
  sha256: string;
  size: number;
  publishedAt: string | null;
  notes: string;
}

/** Valida el documento `releases/latest`. Un dato raro = no se muestra la descarga. */
export function parseRelease(fields: Record<string, unknown>): Release | null {
  const { version, url, sha256, size } = fields;
  if (typeof version !== "string" || version.trim() === "") return null;
  if (typeof url !== "string" || !url.startsWith("https://")) return null;
  if (typeof sha256 !== "string" || !/^[0-9a-f]{64}$/.test(sha256)) return null;
  if (typeof size !== "number" || !Number.isInteger(size) || size <= 0) return null;
  return {
    version: version.trim(),
    url,
    sha256,
    size,
    publishedAt: typeof fields.published_at === "string" ? fields.published_at : null,
    notes: typeof fields.notes === "string" ? fields.notes : "",
  };
}
