"""A decision forest that needs nothing but numpy.

The model is trained with scikit-learn (eval/train_hosts.py) and stored as plain arrays.
Loading a pickle runs whatever is inside it, which is no way to ship a security tool.
"""
from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Sequence

import numpy as np

BLANK = -99.0               # "could not be measured", as a value the trees can split on


class Forest:
    """Nodes of all trees back to back. `left` is -1 in a leaf; `value` is the infected share."""

    def __init__(self, names: Sequence[str], root, feature, cut, left, right, value, **extra):
        self.names = [str(n) for n in names]
        self.root, self.feature, self.cut = np.asarray(root), np.asarray(feature), np.asarray(cut)
        self.left, self.right, self.value = np.asarray(left), np.asarray(right), np.asarray(value, float)
        self.extra = extra

    @classmethod
    def load(cls, path: str | Path) -> "Forest":
        with np.load(path, allow_pickle=False) as d:
            return cls(**{k: d[k] for k in d.files})

    def save(self, path: str | Path) -> None:
        np.savez_compressed(path, names=np.array(self.names), root=self.root.astype(np.int32),
                            feature=self.feature.astype(np.int16), cut=self.cut.astype(np.float32),
                            left=self.left.astype(np.int32), right=self.right.astype(np.int32),
                            value=self.value.astype(np.float32), **self.extra)

    @classmethod
    def from_sklearn(cls, model, names: Sequence[str], **extra) -> "Forest":
        yes = list(model.classes_).index(True)
        parts: Dict[str, List[np.ndarray]] = {k: [] for k in ("feature", "cut", "left", "right", "value")}
        root, at = [], 0
        for e in model.estimators_:
            t = e.tree_
            root.append(at)
            inner = t.children_left >= 0
            share = t.value[:, 0, :] / t.value[:, 0, :].sum(axis=1, keepdims=True)
            parts["feature"].append(np.where(inner, t.feature, 0))
            parts["cut"].append(np.where(inner, t.threshold, 0.0))
            parts["left"].append(np.where(inner, t.children_left + at, -1))
            parts["right"].append(np.where(inner, t.children_right + at, -1))
            parts["value"].append(share[:, yes])
            at += t.node_count
        return cls(names, root, **{k: np.concatenate(v) for k, v in parts.items()}, **extra)

    def _step(self, node: np.ndarray, x: np.ndarray, rows: np.ndarray) -> np.ndarray:
        go_left = x[rows, self.feature[node]] <= self.cut[node]
        return np.where(go_left, self.left[node], self.right[node])

    def predict(self, x: np.ndarray) -> np.ndarray:
        """Share of the vote that says infected, one number per row."""
        x = np.where(np.isfinite(x), x, BLANK).astype(np.float32)
        node = np.tile(self.root, (len(x), 1))
        rows = np.broadcast_to(np.arange(len(x))[:, None], node.shape)
        while True:
            inner = self.left[node] >= 0
            if not inner.any():
                return self.value[node].mean(axis=1)
            node[inner] = self._step(node[inner], x, rows[inner])

    def explain(self, row: np.ndarray) -> Dict[str, float]:
        """How much each measurement moved the vote, added up along every path taken."""
        x = np.where(np.isfinite(row), row, BLANK).astype(np.float32)[None, :]
        node, moved = self.root.copy(), np.zeros(len(self.names))
        while True:
            inner = np.flatnonzero(self.left[node] >= 0)
            if not len(inner):
                break
            at = node[inner]
            nxt = self._step(at, x, np.zeros(len(at), int))
            np.add.at(moved, self.feature[at], self.value[nxt] - self.value[at])
            node[inner] = nxt
        moved /= len(self.root)
        return {n: float(m) for n, m in zip(self.names, moved)}
