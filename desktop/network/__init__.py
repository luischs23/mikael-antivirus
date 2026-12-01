"""Inspector de red DEFENSIVO.

Revisa la configuración de TU equipo y de TU red sin atacar a nadie:

* Wi-Fi: cifrado de la red a la que estás conectado (``wifi``).
* DNS: si alguien cambió los servidores DNS a uno desconocido (``dns``).
* Dispositivos: los que tu PC ya conoce (tabla ARP), y cuáles son nuevos (``devices``).
* Puertos: servicios de tu PC abiertos a la red (``ports``).
* UPnP: puertos que algún programa abrió en el router hacia internet (``upnp``).

Nunca escanea puertos de otros equipos ni prueba contraseñas: eso sería una herramienta
de ataque (y en redes ajenas, como el Wi-Fi de un café, podría ser ilegal).
"""
