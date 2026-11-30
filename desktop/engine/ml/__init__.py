"""Detección por aprendizaje automático (modelo entrenado con EMBER2024).

* :mod:`engine.ml.hashing`: "hashing trick" idéntico al de scikit-learn, sin depender de él.
* :mod:`engine.ml.features`: extrae las 2568 características EMBER2024 (v3) de un PE.
* :mod:`engine.ml.model`: evalúa el modelo (árboles de LightGBM) sin LightGBM.

La app solo necesita ``numpy``, ``pefile`` y ``signify``. LightGBM y scikit-learn se usan
únicamente para ENTRENAR (``training/``), en el equipo del administrador.
"""
