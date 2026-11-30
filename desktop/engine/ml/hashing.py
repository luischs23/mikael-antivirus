"""El "truco del hashing" (feature hashing), igual que ``sklearn.FeatureHasher``.

Problema: hay infinitos nombres posibles de DLL, funciones o secciones, pero el modelo
necesita un vector de tamaño FIJO. Solución: cada texto se convierte en un número con
MurmurHash3 y se usa ``número % tamaño`` como posición en el vector. Dos textos pueden
caer en la misma casilla (colisión); con suficientes casillas, apenas importa.

EMBER2024 genera sus vectores con scikit-learn. Reproducimos exactamente su algoritmo
(``sklearn/feature_extraction/_hashing_fast.pyx``) para no incluir scikit-learn y SciPy
(más de 100 MB) en el instalador. Las pruebas comparan ambos resultados.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable

import numpy as np
import numpy.typing as npt

_C1 = 0xCC9E2D51
_C2 = 0x1B873593
_MASK = 0xFFFFFFFF
_INT32_MIN = -(2**31)


def _rotl(x: int, r: int) -> int:
    return ((x << r) | (x >> (32 - r))) & _MASK


def murmurhash3_32_py(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 de 32 bits con signo, en Python puro (lento, sin dependencias)."""
    h = seed & _MASK
    length = len(data)
    block_end = length - length % 4
    for i in range(0, block_end, 4):
        k = int.from_bytes(data[i : i + 4], "little")
        k = (k * _C1) & _MASK
        k = _rotl(k, 15)
        k = (k * _C2) & _MASK
        h ^= k
        h = _rotl(h, 13)
        h = (h * 5 + 0xE6546B64) & _MASK
    tail = data[block_end:]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if tail:
        k ^= tail[0]
        k = (k * _C1) & _MASK
        k = _rotl(k, 15)
        k = (k * _C2) & _MASK
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & _MASK
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & _MASK
    h ^= h >> 16
    return h - 2**32 if h >= 2**31 else h


def _load_fast() -> Callable[[bytes], int]:
    try:  # versión en C de la librería mmh3 (unas 50 veces más rápida)
        import mmh3
    except ImportError:  # pragma: no cover - depende del entorno
        return murmurhash3_32_py

    def fast(data: bytes) -> int:
        return int(mmh3.hash(data, 0, signed=True))

    return fast


murmurhash3_32: Callable[[bytes], int] = _load_fast()
"""MurmurHash3 x86 de 32 bits con signo y semilla 0 (como scikit-learn)."""


def _index(h: int, n_features: int) -> int:
    # abs(INT32_MIN) desborda en C: scikit-learn lo trata como caso especial.
    if h == _INT32_MIN:
        return (2**31 - 1 - (n_features - 1)) % n_features
    return abs(h) % n_features


def hash_pairs(
    pairs: Iterable[tuple[str, float | str]],
    n_features: int,
    alternate_sign: bool = True,
) -> npt.NDArray[np.float64]:
    """Equivale a ``FeatureHasher(n, input_type="pair").transform([pairs]).toarray()[0]``."""
    out = np.zeros(n_features, dtype=np.float64)
    for name, raw_value in pairs:
        if isinstance(raw_value, str):
            name = f"{name}={raw_value}"
            value = 1.0
        else:
            value = float(raw_value)
        if value == 0:
            continue
        h = murmurhash3_32(name.encode("utf-8"))
        if alternate_sign and h < 0:
            value = -value
        out[_index(h, n_features)] += value
    return out


def hash_strings(
    strings: Iterable[str], n_features: int, alternate_sign: bool = True
) -> npt.NDArray[np.float64]:
    """Equivale a ``FeatureHasher(n, input_type="string").transform([strings])``."""
    return hash_pairs(((s, 1.0) for s in strings), n_features, alternate_sign)
