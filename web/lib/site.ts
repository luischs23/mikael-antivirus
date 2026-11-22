export const SITE = {
  name: "Mikael Antivirus",
  description:
    "Antivirus gratuito para Windows que explica cada detección. Analiza con firmas, reglas YARA y heurística, y funciona sin conexión.",
  url:
    process.env.NEXT_PUBLIC_SITE_URL ??
    (process.env.VERCEL_PROJECT_PRODUCTION_URL
      ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`
      : "http://localhost:3000"),
} as const;

export const NAV = [
  { href: "/caracteristicas", label: "Características" },
  { href: "/descargar", label: "Descargar" },
  { href: "/soporte", label: "Soporte" },
] as const;

// Solo requisitos verificados. Espacio medido con el instalador 1.0.0: la app instalada
// ocupa 143 MB (más tu historial y la cuarentena).
export const REQUIREMENTS = [
  "Windows 10 u 11 de 64 bits",
  "200 MB libres en disco",
  "No necesita permisos de administrador",
  "Internet solo para actualizar las firmas (opcional)",
] as const;
