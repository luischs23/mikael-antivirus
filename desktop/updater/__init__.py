"""Actualización de firmas y telemetría opcional mediante Firebase.

Firebase es SECUNDARIO: la base SQLite local es la principal y el motor nunca consulta
la nube durante un escaneo. Sin internet, todo sigue funcionando.
"""
