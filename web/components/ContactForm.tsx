"use client";

import { useId, useState, type FormEvent } from "react";

import { Button } from "@/components/Button";
import { LIMITS, TOPICS, validateContact, type ContactErrors } from "@/lib/contact";

type Status =
  | { kind: "idle" }
  | { kind: "sending" }
  | { kind: "sent"; email: string }
  | { kind: "error"; message: string };

const field =
  "mt-1 w-full rounded-md border bg-surface px-3 py-2 aria-[invalid=true]:border-danger";

export function ContactForm() {
  const [errors, setErrors] = useState<ContactErrors>({});
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const id = useId();

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    // Campo trampa invisible: las personas no lo ven; los robots de spam suelen rellenarlo.
    if (String(data.get("website") ?? "") !== "") {
      setStatus({ kind: "sent", email: "" });
      return;
    }
    const result = validateContact({
      name: String(data.get("name") ?? ""),
      email: String(data.get("email") ?? ""),
      topic: String(data.get("topic") ?? ""),
      message: String(data.get("message") ?? ""),
    });
    if (!result.ok) {
      setErrors(result.errors);
      const first = Object.keys(result.errors)[0];
      form.querySelector<HTMLElement>(`[name="${first}"]`)?.focus();
      return;
    }
    setErrors({});
    setStatus({ kind: "sending" });
    try {
      // El SDK de Firebase se descarga solo cuando hace falta (no en cada visita).
      const [{ getDb, isFirebaseConfigured }, firestore] = await Promise.all([
        import("@/lib/firebase"),
        import("firebase/firestore"),
      ]);
      if (!isFirebaseConfigured()) {
        throw new Error("El formulario no está disponible en este momento.");
      }
      await firestore.addDoc(firestore.collection(getDb(), "contact_messages"), {
        ...result.data,
        created_at: firestore.serverTimestamp(),
      });
      form.reset();
      setStatus({ kind: "sent", email: result.data.email });
    } catch (error) {
      const permission = error instanceof Error && error.message.includes("permission");
      setStatus({
        kind: "error",
        message: permission
          ? "El servidor rechazó el mensaje. Revisa que todos los campos estén completos."
          : "No se pudo enviar el mensaje. Comprueba tu conexión e inténtalo de nuevo.",
      });
    }
  }

  if (status.kind === "sent") {
    return (
      <div role="status" className="rounded-[14px] border border-brand bg-brand-soft p-6">
        <p className="font-semibold">Mensaje enviado.</p>
        {status.email && (
          <p className="mt-1 text-ink-soft">Te responderemos a {status.email}.</p>
        )}
        <button
          type="button"
          onClick={() => setStatus({ kind: "idle" })}
          className="prose-link mt-3"
        >
          Enviar otro mensaje
        </button>
      </div>
    );
  }

  const describe = (name: keyof ContactErrors) =>
    errors[name] ? { "aria-invalid": true, "aria-describedby": `${id}-${name}-error` } : {};
  const errorText = (name: keyof ContactErrors) =>
    errors[name] ? (
      <p id={`${id}-${name}-error`} className="mt-1 text-sm text-danger">
        {errors[name]}
      </p>
    ) : null;

  return (
    <form noValidate onSubmit={onSubmit} className="space-y-5">
      <div className="grid gap-5 sm:grid-cols-2">
        <div>
          <label htmlFor={`${id}-name`} className="font-semibold">
            Nombre
          </label>
          <input
            id={`${id}-name`}
            name="name"
            autoComplete="name"
            maxLength={LIMITS.name}
            className={`${field} border-line`}
            {...describe("name")}
          />
          {errorText("name")}
        </div>
        <div>
          <label htmlFor={`${id}-email`} className="font-semibold">
            Correo
          </label>
          <input
            id={`${id}-email`}
            name="email"
            type="email"
            autoComplete="email"
            maxLength={LIMITS.email}
            className={`${field} border-line`}
            {...describe("email")}
          />
          {errorText("email")}
        </div>
      </div>
      <div>
        <label htmlFor={`${id}-topic`} className="font-semibold">
          Tema
        </label>
        <select
          id={`${id}-topic`}
          name="topic"
          defaultValue=""
          className={`${field} border-line`}
          {...describe("topic")}
        >
          <option value="" disabled>
            Elige un tema
          </option>
          {TOPICS.map((t) => (
            <option key={t.id} value={t.id}>
              {t.label}
            </option>
          ))}
        </select>
        {errorText("topic")}
      </div>
      <div>
        <label htmlFor={`${id}-message`} className="font-semibold">
          Mensaje
        </label>
        <textarea
          id={`${id}-message`}
          name="message"
          rows={6}
          maxLength={LIMITS.messageMax}
          className={`${field} border-line`}
          {...describe("message")}
        />
        {errorText("message")}
        <p className="mt-1 text-sm text-ink-soft">
          Si es un falso positivo, incluye el nombre de la detección y la huella SHA-256 que
          muestra la app. No adjuntes el archivo.
        </p>
      </div>
      {/* Campo trampa: oculto para personas y lectores de pantalla. */}
      <div className="hidden" aria-hidden="true">
        <label>
          No rellenes este campo
          <input name="website" tabIndex={-1} autoComplete="off" />
        </label>
      </div>
      {status.kind === "error" && (
        <p role="alert" className="rounded-md bg-danger-soft px-4 py-3 text-danger">
          {status.message}
        </p>
      )}
      <Button type="submit" disabled={status.kind === "sending"}>
        {status.kind === "sending" ? "Enviando…" : "Enviar mensaje"}
      </Button>
    </form>
  );
}
