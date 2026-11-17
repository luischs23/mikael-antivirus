import { cacheLife } from "next/cache";

import { decodeFields, documentUrl, parseRelease, type Release } from "@/lib/firestore";

/**
 * Última versión publicada del instalador (documento `releases/latest` de Firestore).
 *
 * Se cachea con el perfil "minutes": Firestore se consulta como mucho una vez por minuto,
 * así una versión publicada desde el panel aparece enseguida en la web. Si Firebase no
 * responde o aún no hay nada publicado, devuelve `null` y la página lo explica.
 */
export async function getLatestRelease(): Promise<Release | null> {
  "use cache";
  cacheLife("minutes");

  const projectId = process.env.NEXT_PUBLIC_FIREBASE_PROJECT_ID;
  if (!projectId) return null;
  try {
    const response = await fetch(documentUrl(projectId, "releases/latest"), {
      signal: AbortSignal.timeout(8000),
    });
    if (!response.ok) return null;
    const body = (await response.json()) as { fields?: Record<string, Record<string, unknown>> };
    return parseRelease(decodeFields(body.fields ?? {}));
  } catch {
    return null;
  }
}
