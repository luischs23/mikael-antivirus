# Firebase de Mikael Antivirus

Firebase es **secundario**: la base SQLite local es la principal y el antivirus funciona sin
internet. Firebase solo distribuye paquetes de firmas e instaladores, y más adelante se
encargará del inicio de sesión del panel de administración y de la telemetría opcional.

| Archivo | Para qué sirve |
|---------|----------------|
| `firestore.rules` | Reglas de seguridad de Firestore |
| `storage.rules` | Reglas de seguridad de Cloud Storage |
| `firebase.json`, `.firebaserc` | Configuración para desplegar con la CLI de Firebase (proyecto `mikael-antivirus`) |
| `firestore.indexes.json` | Índices de Firestore (por ahora ninguno) |

## Qué permiten las reglas

| Ruta | Leer | Escribir |
|------|------|----------|
| Firestore `signatures/latest` | Cualquiera (la app de escritorio no inicia sesión) | Solo administradores. Valida formato, URL HTTPS y versión mayor que la actual |
| Firestore `releases/*` | Cualquiera | Solo administradores |
| Firestore `telemetry/*` | Solo administradores | Cualquiera puede **crear**, con exactamente 6 campos anónimos validados; nadie puede modificar |
| Storage `signatures/signatures-N.db` | Cualquiera | Solo administradores, como máximo 50 MB |
| Storage `installers/MikaelAntivirus-*.exe` | Cualquiera | Solo administradores, como máximo 300 MB |
| Todo lo demás | Nadie | Nadie |

"Administrador" significa un usuario de Firebase Auth con el *custom claim* `admin: true`
(se configura en la Fase 9). La consola web de Firebase no está sujeta a estas reglas,
así que desde ella puedes publicar a mano mientras tanto.

## Desplegar las reglas

```powershell
npm install -g firebase-tools      # una sola vez
firebase login                     # abre el navegador para iniciar sesión
cd firebase
firebase deploy --only firestore:rules,storage
```

También puedes copiar el contenido de `firestore.rules` y `storage.rules` en la consola de
Firebase (Firestore → Reglas, y Storage → Reglas) y pulsar **Publicar**.

## Publicar un paquete de firmas a mano (hasta que exista el panel)

1. Desde `desktop/`, crea el paquete:
   ```powershell
   python main.py signatures build-package signatures-1.db --version 1 --from firmas.txt --rules database\rules
   ```
   El comando imprime `sha256`, `size` y, si usas `--sign-key`, la `signature`.
2. En **Storage**, crea la carpeta `signatures/` y sube `signatures-1.db`. Copia su URL de
   descarga.
3. En **Firestore**, crea la colección `signatures` con el documento `latest` y estos campos:
   `version` (number), `url` (string), `sha256` (string), `size` (number) y, si firmaste el
   paquete, `signature` (string).
4. En el equipo: `python main.py update --check` y después `python main.py update`.

## Firma digital (recomendada)

```powershell
python main.py signatures keygen --out C:\ruta\segura\update_signing_private.pem
```

- Copia la **clave pública** que imprime el comando en `desktop/config/settings.toml`
  → `[updates] public_key`.
- Firma cada paquete con `build-package ... --sign-key C:\ruta\segura\update_signing_private.pem`.
- **La clave privada nunca va al repositorio ni a la nube.** Con ella, aunque alguien
  consiguiera acceso de escritura a Firebase, no podría publicar un paquete que la app acepte.
