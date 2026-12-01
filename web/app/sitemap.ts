import type { MetadataRoute } from "next";

import { SITE } from "@/lib/site";

export default function sitemap(): MetadataRoute.Sitemap {
  return [
    "",
    "/caracteristicas",
    "/descargar",
    "/soporte",
    "/privacidad",
    "/firma-de-codigo",
  ].map((path) => ({
    url: `${SITE.url}${path}`,
    changeFrequency: path === "/descargar" ? "weekly" : "monthly",
    priority: path === "" ? 1 : 0.7,
  }));
}
