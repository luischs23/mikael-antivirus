"""Evalúa el modelo de aprendizaje automático (árboles de decisión) sin LightGBM.

Cómo "piensa" el modelo
    LightGBM entrena cientos de árboles de decisión pequeños. Cada árbol hace
    preguntas del tipo "¿la característica 1287 (importa VirtualAllocEx) es <= 0.5?"
    hasta llegar a una hoja con un número. Se suman las hojas de todos los árboles y
    la función sigmoide convierte la suma en una probabilidad entre 0 y 1.

¿Por qué no usar LightGBM en la app?
    Su librería de Python arrastra SciPy (más de 100 MB). Recorrer árboles es sencillo:
    lo hacemos con NumPy y las pruebas comprueban que el resultado es idéntico al de
    LightGBM.

Formato del modelo (``mikael-gbdt-1``): JSON comprimido con zlib. Viaja dentro del
paquete de firmas, que está firmado con Ed25519. Aun así se valida a fondo al cargarlo
(índices dentro de rango, árboles sin ciclos) para que un archivo dañado nunca pueda
colgar ni tumbar el motor.
"""

from __future__ import annotations

import json
import math
import zlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

import numpy as np
import numpy.typing as npt

from engine.ml.features import FEATURE_DIM, FEATURE_VERSION, FeatureError, feature_vector

MODEL_FORMAT = "mikael-gbdt-1"
MAX_MODEL_BYTES = 64 * 1024 * 1024  # descomprimido
_ZERO_THRESHOLD = 1e-35  # igual que kZeroThreshold de LightGBM
_MISSING_TYPES = {"None": 0, "Zero": 1, "NaN": 2}


class MlModelError(Exception):
    """El modelo no se puede cargar o no es compatible con esta versión de la app."""


@dataclass(frozen=True, slots=True)
class MlScore:
    probability: float
    threshold: float

    @property
    def is_malicious(self) -> bool:
        return self.probability >= self.threshold


@dataclass(frozen=True, slots=True)
class _Tree:
    """Un árbol en forma plana. Hijos: ``>= 0`` nodo interno; ``< 0`` hoja ``-(i+1)``."""

    feature: list[int]
    threshold: list[float]
    left: list[int]
    right: list[int]
    default_left: list[bool]
    missing: list[int]
    values: list[float]


class MlModel:
    """Conjunto de árboles + umbral de decisión + metadatos (métricas, fecha...)."""

    def __init__(
        self,
        trees: list[_Tree],
        threshold: float,
        num_features: int = FEATURE_DIM,
        sigmoid: float = 1.0,
        metadata: Mapping[str, Any] | None = None,
        feature_version: str = FEATURE_VERSION,
    ) -> None:
        if not trees:
            raise MlModelError("El modelo no tiene árboles")
        if not 0.0 < threshold < 1.0:
            raise MlModelError(f"Umbral fuera de rango: {threshold}")
        if feature_version != FEATURE_VERSION or num_features != FEATURE_DIM:
            raise MlModelError(
                f"Modelo para características '{feature_version}' ({num_features}); esta app "
                f"usa '{FEATURE_VERSION}' ({FEATURE_DIM})"
            )
        self.trees = trees
        self.threshold = threshold
        self.num_features = num_features
        self.sigmoid = sigmoid
        self.metadata: dict[str, Any] = dict(metadata or {})
        self.feature_version = feature_version
        self._compile()

    # ------------------------------------------------------------------ carga

    @classmethod
    def from_bytes(cls, blob: bytes) -> MlModel:
        try:
            decompressor = zlib.decompressobj()
            text = decompressor.decompress(blob, MAX_MODEL_BYTES)
            if decompressor.unconsumed_tail:
                raise MlModelError("El modelo descomprimido es demasiado grande")
            data = json.loads(text)
        except (zlib.error, ValueError) as exc:
            raise MlModelError(f"El modelo no se puede leer: {exc}") from exc
        if not isinstance(data, dict) or data.get("format") != MODEL_FORMAT:
            raise MlModelError("Formato de modelo desconocido")
        try:
            trees = [
                _Tree(
                    feature=[int(x) for x in t["f"]],
                    threshold=[float(x) for x in t["t"]],
                    left=[int(x) for x in t["l"]],
                    right=[int(x) for x in t["r"]],
                    default_left=[bool(x) for x in t["d"]],
                    missing=[int(x) for x in t["m"]],
                    values=[float(x) for x in t["v"]],
                )
                for t in data["trees"]
            ]
            return cls(
                trees,
                threshold=float(data["threshold"]),
                num_features=int(data["num_features"]),
                sigmoid=float(data.get("sigmoid", 1.0)),
                metadata=data.get("metadata") or {},
                feature_version=str(data["feature_version"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise MlModelError(f"Modelo con estructura inválida: {exc}") from exc

    def to_bytes(self) -> bytes:
        data = {
            "format": MODEL_FORMAT,
            "feature_version": self.feature_version,
            "num_features": self.num_features,
            "threshold": self.threshold,
            "sigmoid": self.sigmoid,
            "metadata": self.metadata,
            "trees": [
                {
                    "f": t.feature,
                    "t": t.threshold,
                    "l": t.left,
                    "r": t.right,
                    "d": [int(x) for x in t.default_left],
                    "m": t.missing,
                    "v": t.values,
                }
                for t in self.trees
            ],
        }
        return zlib.compress(json.dumps(data, separators=(",", ":")).encode("utf-8"), 9)

    @classmethod
    def from_lightgbm_dump(
        cls, dump: Mapping[str, Any], threshold: float, metadata: Mapping[str, Any] | None = None
    ) -> MlModel:
        """Convierte ``booster.dump_model()`` de LightGBM (objetivo binario) a este formato."""
        objective = str(dump.get("objective", ""))
        if not objective.startswith("binary"):
            raise MlModelError(f"Solo se admiten modelos binarios (objetivo: {objective!r})")
        sigmoid = 1.0
        for part in objective.split():
            if part.startswith("sigmoid:"):
                sigmoid = float(part.split(":", 1)[1])
        if int(dump.get("num_class", 1)) != 1:
            raise MlModelError("El modelo tiene más de una clase")
        trees = [_flatten(info["tree_structure"]) for info in dump["tree_info"]]
        return cls(
            trees,
            threshold=threshold,
            num_features=int(dump["max_feature_idx"]) + 1,
            sigmoid=sigmoid,
            metadata=metadata,
        )

    # ------------------------------------------------------------------ predicción

    def _compile(self) -> None:
        """Valida los árboles y los une en arreglos NumPy para evaluarlos todos a la vez."""
        features: list[int] = []
        thresholds: list[float] = []
        lefts: list[int] = []
        rights: list[int] = []
        defaults: list[bool] = []
        missings: list[int] = []
        values: list[float] = []
        roots: list[int] = []
        self.max_depth = 0
        for number, tree in enumerate(self.trees):
            n_nodes, n_leaves = len(tree.feature), len(tree.values)
            sizes = {
                len(tree.threshold),
                len(tree.left),
                len(tree.right),
                len(tree.default_left),
                len(tree.missing),
            }
            if (n_nodes and sizes != {n_nodes}) or n_leaves != n_nodes + 1:
                raise MlModelError(f"Árbol {number}: tamaños incoherentes")
            if not all(math.isfinite(v) for v in (*tree.values, *tree.threshold)):
                raise MlModelError(f"Árbol {number}: valores no finitos")
            if any(not 0 <= f < self.num_features for f in tree.feature):
                raise MlModelError(f"Árbol {number}: característica fuera de rango")
            if any(m not in (0, 1, 2) for m in tree.missing):
                raise MlModelError(f"Árbol {number}: tipo de valor ausente desconocido")
            node_base, leaf_base = len(features), len(values)
            for i in range(n_nodes):
                for child, target in ((tree.left[i], lefts), (tree.right[i], rights)):
                    if child >= 0:
                        # Los hijos siempre van DESPUÉS del padre: así es imposible un ciclo.
                        if not i < child < n_nodes:
                            raise MlModelError(f"Árbol {number}: enlace entre nodos inválido")
                        target.append(node_base + child)
                    else:
                        if -child - 1 >= n_leaves:
                            raise MlModelError(f"Árbol {number}: hoja fuera de rango")
                        target.append(-(leaf_base - child - 1) - 1)
            features += tree.feature
            thresholds += tree.threshold
            defaults += tree.default_left
            missings += tree.missing
            values += tree.values
            roots.append(node_base if n_nodes else -(leaf_base + 1))
            self.max_depth = max(self.max_depth, n_nodes)

        self._feature = np.array(features, dtype=np.intp)
        self._threshold = np.array(thresholds, dtype=np.float64)
        self._left = np.array(lefts, dtype=np.int64)
        self._right = np.array(rights, dtype=np.int64)
        self._default_left = np.array(defaults, dtype=bool)
        self._missing = np.array(missings, dtype=np.int8)
        self._values = np.array(values, dtype=np.float64)
        self._roots = np.array(roots, dtype=np.int64)

    def raw_score(self, vector: npt.NDArray[np.float32]) -> float:
        """Suma de las hojas alcanzadas en todos los árboles (antes de la sigmoide)."""
        x = np.asarray(vector, dtype=np.float32)
        if x.shape != (self.num_features,):
            raise MlModelError(f"Vector de tamaño {x.shape}, se esperaba ({self.num_features},)")
        node = self._roots.copy()
        active = node >= 0
        for _ in range(self.max_depth + 1):
            if not active.any():
                break
            idx = node[active]
            fval = x[self._feature[idx]].astype(np.float64)
            missing = self._missing[idx]
            is_nan = np.isnan(fval)
            # Mismas reglas que NumericalDecision() de LightGBM:
            fval = np.where(is_nan & (missing != 2), 0.0, fval)
            use_default = ((missing == 1) & (np.abs(fval) <= _ZERO_THRESHOLD)) | (
                (missing == 2) & is_nan
            )
            go_left = np.where(use_default, self._default_left[idx], fval <= self._threshold[idx])
            node[active] = np.where(go_left, self._left[idx], self._right[idx])
            active = node >= 0
        return float(self._values[-node - 1].sum())

    def predict_proba(self, vector: npt.NDArray[np.float32]) -> float:
        """Probabilidad (0-1) de que el archivo sea malicioso."""
        z = self.sigmoid * self.raw_score(vector)
        if z < -700:  # evita desbordar math.exp
            return 0.0
        return 1.0 / (1.0 + math.exp(-z))

    def predict_many(self, matrix: npt.NDArray[np.float32]) -> npt.NDArray[np.float64]:
        return np.array([self.predict_proba(row) for row in matrix], dtype=np.float64)


def _flatten(root: Mapping[str, Any]) -> _Tree:
    """Recorre un árbol anidado de LightGBM y lo convierte en listas planas (preorden)."""
    tree = _Tree([], [], [], [], [], [], [])

    def visit(node: Mapping[str, Any]) -> int:
        if "split_feature" not in node:
            tree.values.append(float(node["leaf_value"]))
            return -len(tree.values)  # hoja i → -(i+1)
        if node.get("decision_type", "<=") != "<=":
            raise MlModelError("Divisiones categóricas no admitidas: entrena sin ellas")
        index = len(tree.feature)
        tree.feature.append(int(node["split_feature"]))
        tree.threshold.append(float(node["threshold"]))
        tree.default_left.append(bool(node.get("default_left", True)))
        tree.missing.append(_MISSING_TYPES.get(str(node.get("missing_type", "None")), 0))
        tree.left.append(0)
        tree.right.append(0)
        tree.left[index] = visit(node["left_child"])
        tree.right[index] = visit(node["right_child"])
        return index

    visit(root)
    return tree


# =============================================================================
# Detector: archivo → probabilidad
# =============================================================================


@dataclass(slots=True)
class MlDetector:
    """Aplica el modelo a ejecutables PE.

    Solo se analizan archivos que empiezan por ``MZ`` y que ``pefile`` reconoce como PE:
    el modelo se entrenó únicamente con ejecutables de Windows, así que su opinión
    sobre otros tipos de archivo no significaría nada.
    """

    model: MlModel
    max_size: int = 32 * 1024 * 1024
    errors: int = field(default=0)

    def score(self, data: bytes) -> MlScore | None:
        if data[:2] != b"MZ" or len(data) > self.max_size:
            return None
        try:
            vector = feature_vector(data)
        except FeatureError:
            self.errors += 1
            return None
        if vector[2] != 1:  # "is_pe": pefile no lo reconoció como PE
            return None
        return MlScore(self.model.predict_proba(vector), self.model.threshold)

    @property
    def model_id(self) -> str:
        return str(self.model.metadata.get("model_id", "sin-id"))
