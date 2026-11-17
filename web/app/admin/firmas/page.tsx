import type { Metadata } from "next";

import { SignaturesPanel } from "@/components/admin/SignaturesPanel";

export const metadata: Metadata = { title: "Firmas | Administración" };

export default function AdminSignaturesPage() {
  return <SignaturesPanel />;
}
