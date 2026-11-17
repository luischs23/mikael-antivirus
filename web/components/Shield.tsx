/** El escudo de Mikael Antivirus (mismo dibujo que el icono de la app de escritorio). */
export function Shield({ className = "", title }: { className?: string; title?: string }) {
  return (
    <svg
      viewBox="0 0 64 64"
      className={className}
      role={title ? "img" : undefined}
      aria-hidden={title ? undefined : true}
      aria-label={title}
    >
      <path
        d="M32 3.8 L56.3 12.8 C56.3 37.1 47.4 51.2 32 60.8 C16.6 51.2 7.7 37.1 7.7 12.8 Z"
        fill="var(--brand)"
      />
      <path
        d="M21.8 32 L29.4 39.7 L42.9 24.3"
        fill="none"
        stroke="#ffffff"
        strokeWidth="5.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
