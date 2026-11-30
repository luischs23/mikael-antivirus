"""Puente de la extensión del navegador en DESARROLLO (lo ejecuta web-host.bat).

En la app instalada, el mismo puente es ``mikael-web-host.exe`` (build/web_host_entry.py).
No lo ejecutes a mano: habla con el navegador por la entrada y salida estándar.
"""

import sys

from protection.native_host import main

if __name__ == "__main__":
    sys.exit(main())
