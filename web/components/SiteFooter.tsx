import Link from "next/link";

import { Shield } from "@/components/Shield";
import { NAV } from "@/lib/site";

export function SiteFooter() {
  return (
    <footer className="mt-24 border-t border-line">
      <div className="mx-auto flex max-w-6xl flex-col gap-6 px-5 py-10 md:flex-row md:items-start md:justify-between">
        <div className="max-w-sm">
          <div className="flex items-center gap-2">
            <Shield className="h-6 w-6" />
            <span className="font-display font-semibold">Mikael Antivirus</span>
          </div>
          <p className="mt-3 text-sm text-ink-soft">
            Antivirus para Windows hecho en Python. Analiza tus archivos en tu equipo, sin enviarlos
            a ningún servidor.
          </p>
        </div>
        <nav aria-label="Pie de página" className="flex flex-wrap gap-x-7 gap-y-2 text-sm">
          <Link href="/" className="text-ink-soft hover:text-ink">
            Inicio
          </Link>
          {NAV.map((item) => (
            <Link key={item.href} href={item.href} className="text-ink-soft hover:text-ink">
              {item.label}
            </Link>
          ))}
        </nav>
      </div>
    </footer>
  );
}
