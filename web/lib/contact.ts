/**
 * Validación del formulario de contacto.
 *
 * Las mismas reglas están en `firebase/firestore.rules` (colección `contact_messages`):
 * aquí sirven para dar buenos mensajes de error; allí, para que nadie pueda saltárselas.
 */

export const TOPICS = [
  { id: "problema", label: "Algo no funciona" },
  { id: "falso-positivo", label: "Marcó un archivo que es seguro" },
  { id: "sugerencia", label: "Sugerencia" },
  { id: "otro", label: "Otro tema" },
] as const;

export type TopicId = (typeof TOPICS)[number]["id"];

export const LIMITS = { name: 80, email: 120, messageMin: 10, messageMax: 4000 } as const;

export interface ContactInput {
  name: string;
  email: string;
  topic: string;
  message: string;
}

export interface ContactMessage {
  name: string;
  email: string;
  topic: TopicId;
  message: string;
}

export type ContactErrors = Partial<Record<keyof ContactInput, string>>;

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export function validateContact(
  input: ContactInput,
): { ok: true; data: ContactMessage } | { ok: false; errors: ContactErrors } {
  const name = input.name.trim();
  const email = input.email.trim();
  const message = input.message.trim();
  const errors: ContactErrors = {};

  if (!name) errors.name = "Escribe tu nombre.";
  else if (name.length > LIMITS.name) errors.name = `Usa como máximo ${LIMITS.name} caracteres.`;

  if (!EMAIL.test(email) || email.length > LIMITS.email)
    errors.email = "Escribe un correo válido para poder responderte.";

  if (!TOPICS.some((t) => t.id === input.topic)) errors.topic = "Elige un tema.";

  if (message.length < LIMITS.messageMin)
    errors.message = `Cuéntanos un poco más (mínimo ${LIMITS.messageMin} caracteres).`;
  else if (message.length > LIMITS.messageMax)
    errors.message = `El mensaje supera los ${LIMITS.messageMax} caracteres.`;

  if (Object.keys(errors).length > 0) return { ok: false, errors };
  return { ok: true, data: { name, email, topic: input.topic as TopicId, message } };
}
