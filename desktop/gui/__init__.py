"""Interfaz gráfica PySide6 (Qt).

Regla de arquitectura: la GUI solo llama al motor (``engine``, ``protection``, ``core``);
el motor nunca importa este paquete. Las tareas largas corren en hilos y se
comunican con la interfaz mediante señales de Qt.
"""
