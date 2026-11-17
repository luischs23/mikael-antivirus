# Mikael Antivirus: página web

Next.js 16 (App Router), TypeScript y Tailwind CSS 4. Se despliega en Vercel.

| Página | Contenido |
|--------|-----------|
| `/` | Presentación, el **inspector de nombres** interactivo, los tres motores y una captura real de la app |
| `/caracteristicas` | Escaneo, tiempo real, cuarentena y actualizaciones |
| `/descargar` | Última versión publicada en Firestore (`releases/latest`), huella SHA-256 y cómo comprobarla |
| `/soporte` | Preguntas frecuentes y formulario de contacto (Firestore `contact_messages`) |
| `/admin` | **Panel de administración**: estadísticas, firmas, versiones y mensajes (solo administradores) |

## Panel de administración (`/admin`)

| Sección | Qué hace |
|---------|----------|
| Estadísticas | Instalaciones activas, escaneos y amenazas de 7 días, actividad diaria de 30 días y versiones en uso (telemetría opcional) |
| Firmas | Publica un paquete creado con `build-package`: verifica SHA-256, tamaño, versión y firma digital, lo sube a Storage y actualiza `signatures/latest` |
| Versiones | Sube el instalador `.exe`, calcula su SHA-256 y publica `releases/latest` (más su historial). `/descargar` lo muestra en alrededor de un minuto |
| Mensajes | Mensajes del formulario de soporte: responder por correo o eliminar |

**Seguridad:** el panel funciona en el navegador con Firebase Auth. Quién puede escribir lo
deciden las reglas de `firebase/`, no este código: aunque alguien lo modificara, Firebase
rechazaría la escritura. Por eso no hay ningún secreto en Vercel.

Para crear el primer administrador, ver [firebase/README.md](../firebase/README.md).

## Desarrollo local

Requisito: Node.js 22 o superior. Este equipo usa nvm; si `node` no se reconoce, ejecuta
`nvm use 24`.

```powershell
cd web
npm install
copy .env.example .env.local      # y completa los valores de Firebase
npm run dev                       # http://localhost:3000
```

| Comando | Para qué |
|---------|----------|
| `npm run dev` | Servidor de desarrollo con recarga automática |
| `npm run check` | Lint, tipos y pruebas (ejecútalo antes de cada commit) |
| `npm run test` | Pruebas unitarias (Vitest) de `lib/` |
| `npm run build` | Build de producción, igual que en Vercel |

## Variables de entorno

Ver `.env.example`. Todas son `NEXT_PUBLIC_*`: **no son secretos**, porque viajan al
navegador. Lo que protege los datos son las reglas de `firebase/firestore.rules`.

Opcional: `NEXT_PUBLIC_SITE_URL` con el dominio final (por ejemplo
`https://mikael-antivirus.vercel.app`), que se usa en el sitemap y en las vistas previas al
compartir enlaces. Si no se define, en Vercel se usa automáticamente el dominio de producción.

## Desplegar en Vercel

1. En vercel.com, elige **Add New → Project** e importa el repositorio de GitHub.
2. En **Root Directory** elige `web`. Es imprescindible, porque el repositorio es un monorepo.
3. Framework: Next.js (se detecta solo).
4. En **Environment Variables**, añade las seis `NEXT_PUBLIC_FIREBASE_*` de tu `.env.local`.
5. Pulsa **Deploy**. Cada `git push` a la rama principal vuelve a desplegar el sitio, y cada
   rama obtiene su propia URL de vista previa.

## Decisiones

- **Las reglas del inspector son las mismas de la app.** `lib/heuristics.ts` traduce las de
  `desktop/engine/heuristics.py`, y sus pruebas usan los mismos casos que las de Python.
- **La versión publicada se lee en el servidor**, por la API REST de Firestore, y se cachea
  una hora (`"use cache"` + `cacheLife("hours")`). Las visitas no consultan Firebase.
- **El SDK de Firebase solo se descarga al enviar el formulario**, mediante un import
  dinámico, así que no aumenta el peso de cada visita.
- **Accesibilidad:** enlace para saltar al contenido, foco visible, etiquetas en todos los
  campos, errores anunciados a lectores de pantalla y respeto de "reducir movimiento".
