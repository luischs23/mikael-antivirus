"use client";

import { useEffect, useState } from "react";

import { Alert, Panel, Section, formatDateTime } from "@/components/admin/ui";
import {
  deleteContactMessage,
  getContactMessages,
  type ContactMessageRecord,
} from "@/lib/admin/firebase-admin";
import { TOPICS } from "@/lib/contact";

const TOPIC_LABEL: Record<string, string> = Object.fromEntries(TOPICS.map((t) => [t.id, t.label]));

export function MessagesPanel() {
  const [messages, setMessages] = useState<ContactMessageRecord[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getContactMessages()
      .then(setMessages)
      .catch(() => setError("No se pudieron leer los mensajes. Comprueba que las reglas están publicadas."));
  }, []);

  async function remove(message: ContactMessageRecord) {
    if (!window.confirm(`¿Eliminar el mensaje de ${message.name}? No se puede deshacer.`)) return;
    try {
      await deleteContactMessage(message.id);
      setMessages((current) => current?.filter((m) => m.id !== message.id) ?? null);
    } catch {
      setError("No se pudo eliminar el mensaje.");
    }
  }

  return (
    <Section
      title="Mensajes de contacto"
      description="Enviados desde la página de soporte. Responde desde tu correo; elimina los que ya atendiste."
    >
      {error && <Alert kind="error">{error}</Alert>}
      {!messages && !error && <p className="text-ink-soft">Cargando mensajes…</p>}
      {messages?.length === 0 && (
        <Panel>
          <p className="text-ink-soft">No hay mensajes pendientes.</p>
        </Panel>
      )}
      <ul className="space-y-4">
        {messages?.map((m) => (
          <li key={m.id}>
            <Panel>
              <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                <div>
                  <p className="font-semibold">
                    {m.name}{" "}
                    <span className="font-normal text-ink-soft">&lt;{m.email}&gt;</span>
                  </p>
                  <p className="text-sm text-ink-soft">
                    {TOPIC_LABEL[m.topic] ?? m.topic}. {formatDateTime(m.createdAt)}
                  </p>
                </div>
                <div className="flex gap-2">
                  <a
                    href={`mailto:${m.email}?subject=${encodeURIComponent("Re: tu mensaje a Mikael Antivirus")}`}
                    className="rounded-md border border-line px-3 py-1.5 text-sm font-semibold hover:border-ink-soft"
                  >
                    Responder
                  </a>
                  <button
                    type="button"
                    onClick={() => remove(m)}
                    className="rounded-md border border-line px-3 py-1.5 text-sm font-semibold text-danger hover:border-danger"
                  >
                    Eliminar
                  </button>
                </div>
              </div>
              <p className="mt-4 whitespace-pre-wrap">{m.message}</p>
            </Panel>
          </li>
        ))}
      </ul>
    </Section>
  );
}
