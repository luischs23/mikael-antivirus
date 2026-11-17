"use client";

import { FirebaseError } from "firebase/app";
import { sendPasswordResetEmail, signInWithEmailAndPassword } from "firebase/auth";
import { useId, useState, type FormEvent } from "react";

import { Button } from "@/components/Button";
import { getAuthClient } from "@/lib/admin/firebase-admin";

const MESSAGES: Record<string, string> = {
  "auth/invalid-credential": "Correo o contraseña incorrectos.",
  "auth/invalid-email": "Escribe un correo válido.",
  "auth/user-disabled": "Esta cuenta está desactivada.",
  "auth/too-many-requests": "Demasiados intentos. Espera unos minutos y vuelve a probar.",
  "auth/network-request-failed": "Sin conexión con Firebase. Revisa tu internet.",
  "auth/operation-not-allowed":
    "El inicio de sesión con correo no está activado en Firebase (Authentication → Método de acceso).",
};

function describe(error: unknown): string {
  if (error instanceof FirebaseError) return MESSAGES[error.code] ?? `Error de Firebase: ${error.code}`;
  return "No se pudo iniciar sesión.";
}

export function LoginForm() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ kind: "error" | "info"; text: string } | null>(null);
  const id = useId();

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    try {
      await signInWithEmailAndPassword(getAuthClient(), email.trim(), password);
    } catch (error) {
      setMessage({ kind: "error", text: describe(error) });
    } finally {
      setBusy(false);
    }
  }

  async function resetPassword() {
    if (!email.trim()) {
      setMessage({ kind: "error", text: "Escribe tu correo para enviarte el enlace." });
      return;
    }
    try {
      await sendPasswordResetEmail(getAuthClient(), email.trim());
    } catch {
      // Por seguridad, la respuesta es la misma exista o no la cuenta.
    }
    setMessage({
      kind: "info",
      text: "Si el correo tiene cuenta, recibirás un enlace para cambiar la contraseña.",
    });
  }

  return (
    <div className="max-w-md">
      <h1 className="text-3xl font-semibold tracking-tight">Administración</h1>
      <p className="mt-2 text-ink-soft">Acceso solo para el equipo de Mikael Antivirus.</p>
      <form onSubmit={onSubmit} className="mt-8 space-y-5">
        <div>
          <label htmlFor={`${id}-email`} className="font-semibold">
            Correo
          </label>
          <input
            id={`${id}-email`}
            type="email"
            autoComplete="username"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="mt-1 w-full rounded-md border border-line bg-surface px-3 py-2"
          />
        </div>
        <div>
          <label htmlFor={`${id}-password`} className="font-semibold">
            Contraseña
          </label>
          <input
            id={`${id}-password`}
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="mt-1 w-full rounded-md border border-line bg-surface px-3 py-2"
          />
        </div>
        {message && (
          <p
            role={message.kind === "error" ? "alert" : "status"}
            className={`rounded-md px-4 py-3 ${
              message.kind === "error" ? "bg-danger-soft text-danger" : "bg-brand-soft"
            }`}
          >
            {message.text}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-4">
          <Button type="submit" disabled={busy}>
            {busy ? "Entrando…" : "Iniciar sesión"}
          </Button>
          <button type="button" onClick={resetPassword} className="prose-link">
            Olvidé mi contraseña
          </button>
        </div>
      </form>
    </div>
  );
}
