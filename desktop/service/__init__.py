"""Servicio de Windows (Fase 19): la protección en tiempo real corre como SYSTEM.

* ``paths``: dónde guarda sus datos y qué carpetas de cada usuario vigila.
* ``protocol``: mensajes entre la app (o la CLI) y el servicio.
* ``pipe``: la tubería con nombre por la que hablan (con permisos y verificación).
* ``host``: la protección en sí y las órdenes que acepta (con autorización).
* ``selfprotect``: autoprotección (permisos del servicio, del proceso y de sus datos).
* ``client``: lo que usan la GUI y la CLI para hablar con el servicio.
* ``winservice``: la integración con el administrador de servicios de Windows.
"""
