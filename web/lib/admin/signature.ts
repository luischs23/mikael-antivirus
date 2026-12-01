/**
 * Verificación de la firma digital Ed25519 de un paquete de firmas, en el navegador.
 *
 * Es la misma comprobación que hace la app de escritorio antes de instalar un paquete
 * (`updater/package.py`): se firma el SHA-256 del paquete escrito en hexadecimal.
 * Verificarla aquí evita publicar un paquete que la app luego rechazaría.
 */

export type SignatureCheck = "valid" | "invalid" | "unsupported";

function fromBase64(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value.trim());
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function verifyEd25519(
  publicKeyBase64: string,
  message: string,
  signatureBase64: string,
): Promise<SignatureCheck> {
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey(
      "raw",
      fromBase64(publicKeyBase64),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
  } catch (error) {
    // Navegadores antiguos sin Ed25519 en WebCrypto: no se puede comprobar aquí
    // (la app de escritorio lo comprobará igualmente antes de instalar).
    if (error instanceof DOMException && error.name === "NotSupportedError") return "unsupported";
    return "invalid"; // clave pública mal copiada
  }
  try {
    const ok = await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      fromBase64(signatureBase64),
      new TextEncoder().encode(message),
    );
    return ok ? "valid" : "invalid";
  } catch {
    return "invalid"; // firma que no es base64 o con longitud incorrecta
  }
}

export function verifyPackageSignature(
  publicKeyBase64: string,
  sha256Hex: string,
  signatureBase64: string,
): Promise<SignatureCheck> {
  return verifyEd25519(publicKeyBase64, sha256Hex, signatureBase64);
}

/**
 * Texto que firma `python main.py release sign` (desktop/updater/app_updater.py,
 * `release_message`). Cubre versión, SHA-256 y tamaño: así nadie puede publicar un
 * instalador viejo con un número de versión nuevo.
 */
export function releaseMessage(version: string, sha256Hex: string, size: number): string {
  return `mikael-release:v1\n${version}\n${sha256Hex}\n${size}`;
}

export function verifyReleaseSignature(
  publicKeyBase64: string,
  release: { version: string; sha256: string; size: number },
  signatureBase64: string,
): Promise<SignatureCheck> {
  return verifyEd25519(
    publicKeyBase64,
    releaseMessage(release.version, release.sha256, release.size),
    signatureBase64,
  );
}
