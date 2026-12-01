import { describe, expect, it } from "vitest";

import { sha256OfFile } from "@/lib/admin/hashing";
import {
  checkPackage,
  checkRelease,
  checkReleaseManifest,
  compareVersions,
  installerFileName,
  packageFileName,
  parseManifest,
  parseReleaseManifest,
  type PackageManifest,
  type ReleaseManifest,
} from "@/lib/admin/publishing";
import {
  releaseMessage,
  verifyPackageSignature,
  verifyReleaseSignature,
} from "@/lib/admin/signature";
import { computeStats, type TelemetryReport } from "@/lib/admin/stats";

// ------------------------------------------------------------------ hash por bloques

describe("sha256OfFile", () => {
  it("coincide con valores conocidos y reporta progreso", async () => {
    const progress: number[] = [];
    const abc = await sha256OfFile(new Blob(["abc"]), (p) => progress.push(p));
    expect(abc).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect(progress.at(-1)).toBe(1);
    expect(await sha256OfFile(new Blob([]))).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
  });

  it("da el mismo resultado que WebCrypto con archivos de varios bloques", async () => {
    const data = new Uint8Array(3 * 1024 * 1024).map((_, i) => i % 251);
    const expected = Buffer.from(await crypto.subtle.digest("SHA-256", data)).toString("hex");
    expect(await sha256OfFile(new Blob([data]))).toBe(expected);
  });
});

// ------------------------------------------------------------------ firma Ed25519

async function keypair() {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const raw = await crypto.subtle.exportKey("raw", pair.publicKey);
  return { pair, publicB64: Buffer.from(raw).toString("base64") };
}

async function sign(key: CryptoKey, text: string): Promise<string> {
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, key, new TextEncoder().encode(text));
  return Buffer.from(sig).toString("base64");
}

describe("verifyPackageSignature (mismo esquema que updater/package.py)", () => {
  it("acepta la firma correcta y rechaza las demás", async () => {
    const sha = "a".repeat(64);
    const { pair, publicB64 } = await keypair();
    const signature = await sign(pair.privateKey, sha);
    expect(await verifyPackageSignature(publicB64, sha, signature)).toBe("valid");
    expect(await verifyPackageSignature(publicB64, "b".repeat(64), signature)).toBe("invalid");
    const other = await keypair();
    expect(await verifyPackageSignature(other.publicB64, sha, signature)).toBe("invalid");
    expect(await verifyPackageSignature(publicB64, sha, "no es base64 !!")).toBe("invalid");
    expect(await verifyPackageSignature("QUJD", sha, signature)).toBe("invalid"); // clave rota
  });

  it("acepta una firma real hecha por la herramienta de Python (build-package --sign-key)", async () => {
    // Generado con desktop/updater/package.py: generate_keypair() + sign_digest().
    // Esta clave es solo de prueba: no es la clave del proyecto.
    const publicKey = "iEHhtIv2LytVdkaA7OgdlHYQsuzkIeUp8MRQTYY3NCU=";
    const sha = "f0e1".repeat(16);
    const signature =
      "2qVcCR1Gvpwux/LAJO2ImFytcnKvdcdMLajvoViMJTYWiKwfmeLK2sG4zfiFshxr4y9KXrlu1WTfoVINkVsLCw==";
    expect(await verifyPackageSignature(publicKey, sha, signature)).toBe("valid");
    expect(await verifyPackageSignature(publicKey, "0".repeat(64), signature)).toBe("invalid");
  });
});

// ------------------------------------------------------------------ manifiesto y paquete

const CLI_OUTPUT = `✔ Paquete creado: signatures-3.db
  12 firmas · 2 reglas · 8.0 KB
{
  "version": 3,
  "url": "https://…/signatures%2Fsignatures-3.db?alt=media",
  "sha256": "${"c".repeat(64)}",
  "size": 8192,
  "signature": "c2lnbmF0dXJh",
  "signature_count": 12,
  "rule_count": 2
}`;

describe("parseManifest", () => {
  it("lee la salida completa de build-package", () => {
    expect(parseManifest(CLI_OUTPUT)).toEqual({
      version: 3,
      sha256: "c".repeat(64),
      size: 8192,
      signature: "c2lnbmF0dXJh",
      signatureCount: 12,
      ruleCount: 2,
    });
  });

  it.each([
    ["texto sin json", "No es un JSON"],
    ['{"sha256": "x"}', "versión"],
    [`{"version": 1, "sha256": "corto", "size": 1}`, "SHA-256"],
    [`{"version": 1, "sha256": "${"c".repeat(64)}"}`, "tamaño"],
  ])("rechaza %s", (text, message) => {
    const result = parseManifest(text);
    expect("error" in result && result.error).toContain(message);
  });

  it("firma vacía = sin firma", () => {
    const result = parseManifest(`{"version": 1, "sha256": "${"c".repeat(64)}", "size": 5, "signature": null}`);
    expect("error" in result ? null : result.signature).toBeNull();
  });
});

describe("checkPackage", () => {
  const manifest: PackageManifest = {
    version: 3,
    sha256: "c".repeat(64),
    size: 8192,
    signature: "c2ln",
    signatureCount: 12,
    ruleCount: 2,
  };
  const ok = {
    fileName: "signatures-3.db",
    fileSize: 8192,
    fileSha256: "c".repeat(64),
    manifest,
    currentVersion: 2,
    requireSignature: true,
  };

  it("acepta el paquete correcto", () => {
    expect(checkPackage(ok)).toEqual([]);
    expect(packageFileName(3)).toBe("signatures-3.db");
  });

  it("detecta otro archivo, versión vieja y falta de firma", () => {
    const errors = checkPackage({
      ...ok,
      fileSize: 1,
      fileSha256: "d".repeat(64),
      currentVersion: 3,
      manifest: { ...manifest, signature: null },
    });
    expect(errors).toHaveLength(4);
  });
});

// ------------------------------------------------------------------ versiones

describe("versiones de la app", () => {
  it("compara versiones semánticas", () => {
    expect(compareVersions("0.10.0", "0.9.9")).toBeGreaterThan(0);
    expect(compareVersions("1.0.0", "1.0.0")).toBe(0);
    expect(compareVersions("1.0.0", "1.0.1")).toBeLessThan(0);
    expect(installerFileName(" 0.8.0 ")).toBe("MikaelAntivirus-0.8.0.exe");
  });

  it("valida el formulario", () => {
    const ok = { version: "0.8.0", fileName: "setup.EXE", fileSize: 10, notes: "", currentVersion: "0.7.0" };
    expect(checkRelease(ok)).toEqual([]);
    expect(checkRelease({ ...ok, version: "0.7.0" })[0]).toContain("mayor");
    expect(checkRelease({ ...ok, version: "v1" })[0]).toContain("formato");
    expect(checkRelease({ ...ok, fileName: "setup.zip", fileSize: 0 })).toHaveLength(2);
  });
});

// ------------------------------------------------------------------ estadísticas

describe("computeStats", () => {
  const now = new Date("2026-11-20T12:00:00Z");
  const report = (id: string, daysAgo: number, extra: Partial<TelemetryReport> = {}): TelemetryReport => ({
    installId: id,
    appVersion: "0.7.0",
    signaturesVersion: 1,
    scans7d: 2,
    threats7d: 1,
    sentAt: new Date(now.getTime() - daysAgo * 86_400_000),
    ...extra,
  });

  it("usa solo el informe más reciente de cada instalación", () => {
    const stats = computeStats(
      [
        report("a", 3, { scans7d: 1 }),
        report("a", 1, { scans7d: 5, appVersion: "0.8.0" }), // el más reciente de "a"
        report("b", 2, { scans7d: 3, threats7d: 0 }),
        report("c", 10), // fuera de los 7 días
      ],
      now,
    );
    expect(stats.activeInstalls).toBe(2);
    expect(stats.scans7d).toBe(8);
    expect(stats.threats7d).toBe(1);
    expect(stats.versions).toEqual([
      { version: "0.8.0", installs: 1 },
      { version: "0.7.0", installs: 1 },
    ]);
  });

  it("serie diaria completa, con ceros donde no hay datos", () => {
    const stats = computeStats([report("a", 0), report("b", 0), report("a", 2)], now, 5);
    expect(stats.daily.map((d) => d.installs)).toEqual([0, 0, 1, 0, 2]);
    expect(stats.daily.at(-1)?.day).toBe("2026-11-20");
  });

  it("sin datos", () => {
    const stats = computeStats([], now);
    expect(stats).toMatchObject({ activeInstalls: 0, scans7d: 0, versions: [] });
    expect(stats.daily).toHaveLength(30);
  });
});

// ------------------------------------------------------------------ versiones firmadas

describe("firma de versiones (mismo esquema que updater/app_updater.py)", () => {
  // Generado con desktop/updater/app_updater.py: sign_release(clave, "1.2.0", "ab"*32, 123456).
  // Clave solo de prueba (bytes 0..31): no es la clave del proyecto.
  const publicKey = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=";
  const release = { version: "1.2.0", sha256: "ab".repeat(32), size: 123456 };
  const signature =
    "wlpEhYk4oDKrjfWQG8SOUJL1fa4L65QqrLBd4RdVOeN6Ch1PAkIIdy/HWcptj60oHdhI9vflmEjXPGfWs3BqCw==";

  it("el mensaje firmado es el mismo que en Python", () => {
    expect(releaseMessage("1.2.0", "ab".repeat(32), 123456)).toBe(
      `mikael-release:v1\n1.2.0\n${"ab".repeat(32)}\n123456`,
    );
  });

  it("acepta la firma real y rechaza cualquier cambio", async () => {
    expect(await verifyReleaseSignature(publicKey, release, signature)).toBe("valid");
    // Un instalador viejo no puede hacerse pasar por una versión nueva.
    expect(await verifyReleaseSignature(publicKey, { ...release, version: "9.0.0" }, signature)).toBe(
      "invalid",
    );
    expect(await verifyReleaseSignature(publicKey, { ...release, size: 1 }, signature)).toBe("invalid");
    // Y la firma de un paquete de firmas no sirve para un instalador.
    expect(await verifyPackageSignature(publicKey, release.sha256, signature)).toBe("invalid");
  });
});

const RELEASE_OUTPUT = `✔ Versión 1.2.0 firmada: MikaelAntivirus-1.2.0.exe
Pega este JSON en /admin → Versiones junto con el mismo archivo:
{
  "version": "1.2.0",
  "sha256": "${"ab".repeat(32)}",
  "size": 123456,
  "signature": "c2ln"
}`;

describe("parseReleaseManifest / checkReleaseManifest", () => {
  it("lee la salida completa de release sign", () => {
    expect(parseReleaseManifest(RELEASE_OUTPUT)).toEqual({
      version: "1.2.0",
      sha256: "ab".repeat(32),
      size: 123456,
      signature: "c2ln",
    });
  });

  it("rechaza manifiestos incompletos", () => {
    expect(parseReleaseManifest("hola")).toHaveProperty("error");
    expect(parseReleaseManifest(RELEASE_OUTPUT.replace('"c2ln"', '""'))).toHaveProperty("error");
    expect(parseReleaseManifest(RELEASE_OUTPUT.replace('"1.2.0"', '"1.2"'))).toHaveProperty("error");
  });

  it("detecta que el archivo elegido no es el firmado", () => {
    const manifest = parseReleaseManifest(RELEASE_OUTPUT) as ReleaseManifest;
    const ok = { version: "1.2.0", fileSize: 123456, fileSha256: "ab".repeat(32), manifest };
    expect(checkReleaseManifest(ok)).toEqual([]);
    expect(checkReleaseManifest({ ...ok, fileSha256: "cd".repeat(32) })).toHaveLength(1);
    expect(checkReleaseManifest({ ...ok, fileSize: 1, version: "1.3.0" })).toHaveLength(2);
  });
});
