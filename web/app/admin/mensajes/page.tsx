import type { Metadata } from "next";

import { MessagesPanel } from "@/components/admin/MessagesPanel";

export const metadata: Metadata = { title: "Mensajes | Administración" };

export default function AdminMessagesPage() {
  return <MessagesPanel />;
}
