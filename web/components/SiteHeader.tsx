import Link from "next/link";

import { ButtonLink } from "@/components/Button";
import { Shield } from "@/components/Shield";
import { NAV } from "@/lib/site";

export function SiteHeader() {
  return (
    <header className="border-b border-line">
      <div className="mx-auto flex max-w-6xl items-center gap-6 px-5 py-4">
        <Link href="/" className="flex items-center gap-2.5" aria-label="Mikael Antivirus, inicio">
          <Shield className="h-8 w-8" />
          <span className="font-display text-lg font-semibold tracking-tight">Mikael Antivirus</span>
        </Link>

        <nav aria-label="Principal" className="ml-auto hidden items-center gap-7 md:flex">
          {NAV.filter((item) => item.href !== "/descargar").map((item) => (
            <Link key={item.href} href={item.href} className="text-ink-soft hover:text-ink">
              {item.label}
            </Link>
          ))}
          <ButtonLink href="/descargar" className="py-2">
            Descargar
          </ButtonLink>
        </nav>

        {/* Móvil: menú desplegable nativo (funciona sin JavaScript y con teclado). */}
        <details className="relative ml-auto md:hidden">
          <summary className="cursor-pointer list-none rounded-md border border-line px-3 py-1.5 font-semibold [&::-webkit-details-marker]:hidden">
            Menú
          </summary>
          <nav
            aria-label="Principal"
            className="absolute right-0 z-20 mt-2 flex w-56 flex-col rounded-md border border-line bg-surface p-2"
          >
            {NAV.map((item) => (
              <Link key={item.href} href={item.href} className="rounded px-3 py-2.5 hover:bg-brand-soft">
                {item.label}
              </Link>
            ))}
          </nav>
        </details>
      </div>
    </header>
  );
}
