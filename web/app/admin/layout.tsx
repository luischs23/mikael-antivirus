import type { Metadata } from "next";

import { AdminApp } from "@/components/admin/AdminApp";

export const metadata: Metadata = {
  title: "Administración",
  robots: { index: false, follow: false }, // el panel no debe aparecer en buscadores
};

/**
 * El panel funciona en el navegador con Firebase Auth. La seguridad NO depende de este
 * código: las reglas de Firestore y Storage solo aceptan escrituras de administradores.
 */
export default function AdminLayout({ children }: LayoutProps<"/admin">) {
  return <AdminApp>{children}</AdminApp>;
}
