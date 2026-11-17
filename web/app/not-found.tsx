import { ButtonLink } from "@/components/Button";

export default function NotFound() {
  return (
    <div className="mx-auto max-w-6xl px-5 pt-20">
      <h1 className="text-4xl font-semibold tracking-tight">Esta página no existe</h1>
      <p className="mt-4 max-w-xl text-ink-soft">
        Puede que el enlace esté mal escrito o que la página se haya movido.
      </p>
      <div className="mt-8 flex flex-wrap gap-3">
        <ButtonLink href="/">Ir al inicio</ButtonLink>
        <ButtonLink href="/descargar" variant="secondary">
          Descargar Mikael Antivirus
        </ButtonLink>
      </div>
    </div>
  );
}
