import { describe, expect, it } from "vitest";

import { RTLO, THRESHOLD, analyzeName, revealHidden, splitExtension } from "@/lib/heuristics";

// Los mismos casos que desktop/tests/test_heuristics.py: la web y la app deben coincidir.

describe("splitExtension (igual que os.path.splitext)", () => {
  it.each([
    ["factura.pdf.exe", ["factura.pdf", ".exe"]],
    ["sin_extension", ["sin_extension", ""]],
    [".config", [".config", ""]],
    ["..oculto", ["..oculto", ""]],
    ["carpeta.v2\\archivo", ["carpeta.v2\\archivo", ""]],
    ["a.", ["a", "."]],
  ])("%s", (name, expected) => {
    expect(splitExtension(name)).toEqual(expected);
  });
});

describe("analyzeName", () => {
  it.each(["setup.exe", "foto.jpg", "informe.pdf", "backup.tar.gz", "app.v2.exe", "notas.txt.bak"])(
    "%s es limpio",
    (name) => {
      const result = analyzeName(name);
      expect(result.score).toBe(0);
      expect(result.verdict).toBe("limpio");
    },
  );

  it.each(["factura.pdf.exe", "FOTO.JPG.scr", "cv.docx.js"])("%s tiene doble extensión", (name) => {
    const result = analyzeName(name);
    expect(result.findings.map((f) => f.id)).toContain("Name.DoubleExtension");
    expect(result.verdict).toBe("sospechoso");
  });

  it("detecta el relleno de espacios", () => {
    const result = analyzeName(`factura.pdf${" ".repeat(20)}.exe`);
    expect(result.findings.map((f) => f.id)).toEqual([
      "Name.DoubleExtension",
      "Name.PaddedExtension",
    ]);
    expect(result.score).toBe(100);
  });

  it("detecta el carácter RTLO", () => {
    const result = analyzeName(`foto${RTLO}gpj.exe`);
    expect(result.hasRtlo).toBe(true);
    expect(result.findings[0].id).toBe("Name.RightToLeftOverride");
    expect(result.verdict).toBe("sospechoso");
    expect(revealHidden(result.name)).toBe("foto[RTLO]gpj.exe");
  });

  it("la ubicación sola no basta", () => {
    const result = analyzeName("setup.exe", "temp");
    expect(result.score).toBe(25);
    expect(result.score).toBeLessThan(THRESHOLD);
    expect(result.verdict).toBe("limpio");
  });

  it("varios indicios juntos sí", () => {
    expect(analyzeName("factura.pdf.exe", "temp").score).toBe(85);
    expect(analyzeName("factura.pdf.exe", "inicio").score).toBe(95);
  });

  it("la ubicación solo cuenta para ejecutables", () => {
    expect(analyzeName("datos.json", "inicio").score).toBe(0);
  });
});
