"""Punto de entrada de mikael-web-host.exe: el puente que arranca Chrome/Edge para que la
extensión de Mikael consulte si una página es maliciosa (ver protection/native_host.py)."""

import sys

from protection.native_host import main

if __name__ == "__main__":
    sys.exit(main())
