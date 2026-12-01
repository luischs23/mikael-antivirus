"""Punto de entrada de mikael-service.exe: el servicio de Windows que protege el equipo
como SYSTEM aunque la ventana esté cerrada (ver service/winservice.py).

Lo arranca el administrador de servicios de Windows; no se ejecuta a mano. Para probarlo
sin instalarlo: ``mikael-cli service run``.
"""

from service.winservice import service_main

if __name__ == "__main__":
    service_main()
