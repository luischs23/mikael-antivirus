import Image from "next/image";

/** Captura real de la app de escritorio, enmarcada como una ventana. */
export function Screenshot({
  src,
  alt,
  caption,
  preload = false,
}: {
  src: string;
  alt: string;
  caption?: string;
  /** Precargar (solo para la imagen visible al abrir la página). En Next 16 sustituye a `priority`. */
  preload?: boolean;
}) {
  return (
    <figure>
      <div className="overflow-hidden rounded-[10px] border border-line bg-surface">
        <Image
          src={src}
          alt={alt}
          width={1280}
          height={800}
          preload={preload}
          sizes="(min-width: 1152px) 1088px, 100vw"
          className="h-auto w-full"
        />
      </div>
      {caption && <figcaption className="mt-3 text-sm text-ink-soft">{caption}</figcaption>}
    </figure>
  );
}
