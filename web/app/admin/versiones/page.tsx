import type { Metadata } from "next";

import { ReleasesPanel } from "@/components/admin/ReleasesPanel";

export const metadata: Metadata = { title: "Versiones | Administración" };

export default function AdminReleasesPage() {
  return <ReleasesPanel />;
}
