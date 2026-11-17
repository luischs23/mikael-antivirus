import { createSHA256 } from "hash-wasm";

/**
 * SHA-256 de un archivo leído POR BLOQUES (como en la app de escritorio).
 *
 * `crypto.subtle.digest` exigiría cargar el archivo entero en memoria: con un
 * instalador de 300 MB eso puede bloquear la pestaña. Aquí se procesa a trozos y se
 * informa del progreso (0 a 1).
 */
export async function sha256OfFile(
  file: Blob,
  onProgress?: (fraction: number) => void,
): Promise<string> {
  const hasher = await createSHA256();
  hasher.init();
  const reader = file.stream().getReader();
  let done = 0;
  for (;;) {
    const { value, done: finished } = await reader.read();
    if (finished) break;
    hasher.update(value);
    done += value.byteLength;
    onProgress?.(file.size === 0 ? 1 : done / file.size);
  }
  onProgress?.(1);
  return hasher.digest("hex");
}
