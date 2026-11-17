"use client";

import { useState } from "react";

export function CopyButton({ text, label = "Copiar" }: { text: string; label?: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setState("copied");
    } catch {
      setState("failed"); // p. ej. el navegador bloquea el portapapeles
    }
    setTimeout(() => setState("idle"), 2500);
  }

  return (
    <button
      type="button"
      onClick={copy}
      className="shrink-0 rounded-md border border-line px-3 py-1.5 text-sm font-semibold hover:border-ink-soft"
    >
      <span aria-live="polite">
        {state === "copied" ? "Copiado" : state === "failed" ? "Selecciónalo y copia" : label}
      </span>
    </button>
  );
}
