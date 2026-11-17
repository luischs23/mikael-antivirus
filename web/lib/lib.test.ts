import { describe, expect, it } from "vitest";

import { LIMITS, validateContact } from "@/lib/contact";
import { decodeFields, documentUrl, parseRelease } from "@/lib/firestore";
import { formatBytes, formatDate } from "@/lib/format";

describe("Firestore REST", () => {
  it("decodifica los tipos", () => {
    expect(
      decodeFields({
        s: { stringValue: "hola" },
        i: { integerValue: "42" },
        d: { doubleValue: 1.5 },
        b: { booleanValue: true },
        n: { nullValue: null },
        t: { timestampValue: "2026-01-01T00:00:00Z" },
        m: { mapValue: { fields: { x: { integerValue: "1" } } } },
        a: { arrayValue: { values: [{ stringValue: "y" }] } },
        raro: { geoPointValue: {} },
      }),
    ).toEqual({
      s: "hola",
      i: 42,
      d: 1.5,
      b: true,
      n: null,
      t: "2026-01-01T00:00:00Z",
      m: { x: 1 },
      a: ["y"],
      raro: null,
    });
  });

  it("arma la URL del documento", () => {
    expect(documentUrl("mikael-antivirus", "releases/latest")).toBe(
      "https://firestore.googleapis.com/v1/projects/mikael-antivirus/databases/(default)/documents/releases/latest",
    );
  });
});

describe("parseRelease", () => {
  const good = {
    version: "0.7.0",
    url: "https://firebasestorage.googleapis.com/v0/b/x/o/installers%2FMikaelAntivirus-0.7.0.exe",
    sha256: "a".repeat(64),
    size: 123456,
    published_at: "2026-11-01T10:00:00Z",
    notes: "Primera versión",
  };

  it("acepta un documento válido", () => {
    expect(parseRelease(good)).toEqual({
      version: "0.7.0",
      url: good.url,
      sha256: good.sha256,
      size: 123456,
      publishedAt: "2026-11-01T10:00:00Z",
      notes: "Primera versión",
    });
  });

  it.each([
    { version: "" },
    { version: 7 },
    { url: "http://inseguro.com/a.exe" },
    { sha256: "ABC" },
    { size: 0 },
    { size: 1.5 },
    { size: "100" },
  ])("rechaza %o", (override) => {
    expect(parseRelease({ ...good, ...override })).toBeNull();
  });
});

describe("validateContact", () => {
  const ok = { name: "Ana", email: "ana@ejemplo.com", topic: "sugerencia", message: "Me gustaría X." };

  it("acepta y limpia espacios", () => {
    const result = validateContact({ ...ok, name: "  Ana  " });
    expect(result).toEqual({ ok: true, data: { ...ok, name: "Ana" } });
  });

  it("explica cada error", () => {
    const result = validateContact({ name: " ", email: "ana@", topic: "spam", message: "corto" });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(Object.keys(result.errors).sort()).toEqual(["email", "message", "name", "topic"]);
    }
  });

  it("respeta los límites", () => {
    const long = validateContact({ ...ok, message: "x".repeat(LIMITS.messageMax + 1) });
    expect(long.ok).toBe(false);
    const longName = validateContact({ ...ok, name: "n".repeat(LIMITS.name + 1) });
    expect(longName.ok).toBe(false);
  });
});

describe("formato", () => {
  it.each([
    [500, "500 B"],
    [2048, "2 KB"],
    [5 * 1024 * 1024, "5 MB"],
  ])("%d bytes", (size, text) => {
    expect(formatBytes(size)).toBe(text);
  });

  it("fechas", () => {
    expect(formatDate(null)).toBeNull();
    expect(formatDate("no es fecha")).toBeNull();
    expect(formatDate("2026-11-01T10:00:00Z")).toContain("2026");
  });
});
