# Cómo contribuir

¡Gracias por querer ayudar! Mikael Antivirus es software libre (GPL-3.0-or-later).

## Antes de empezar

- Para cambios grandes, abre primero un issue y comenta la idea.
- **Nunca subas malware real** al repositorio, ni en issues ni en pull requests. Para las
  pruebas se usan archivos inofensivos (como EICAR) generados en el momento; ver
  `desktop/tests/fixtures/README.md`.
- Los fallos de seguridad se reportan en privado: ver [SECURITY.md](SECURITY.md).

## Preparar el entorno

Las instrucciones completas están en el [README](README.md). En resumen:

```powershell
cd desktop
py -3.12 -m venv .venv
.venv\Scripts\pip install -r requirements.txt -r requirements-dev.txt
.venv\Scripts\python -m pytest
```

Para la web (`web/`): `npm install` y `npm run check`.

## Antes de abrir un pull request

En `desktop/`:

```powershell
.venv\Scripts\python -m ruff check .
.venv\Scripts\python -m ruff format --check .
.venv\Scripts\python -m mypy
.venv\Scripts\python -m pytest
```

En `web/`: `npm run check`.

- Añade pruebas para lo que cambies.
- Escribe los comentarios y los mensajes para el usuario en español.
- Un mantenedor revisa cada pull request de alguien de fuera del equipo antes de unirlo.
  Es una condición de la firma de código gratuita (ver [CODE_SIGNING.md](CODE_SIGNING.md)).

## Licencia de tus contribuciones

Al enviar un pull request aceptas que tu contribución se publique con la misma licencia
del proyecto, **GPL-3.0-or-later**.
