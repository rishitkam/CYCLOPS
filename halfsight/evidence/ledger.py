"""
WIRESEAL: tamper-evident evidence.

Each alert becomes a *bundle*: the alert, its flow record, a Merkle root over the
raw packet hashes, the features, and the model version that decided. Bundles are
batched into blocks. A block holds the Merkle root of its bundles, the hash of the
block before it, and an Ed25519 signature.

What that buys, stated carefully:
  * Edit any sealed bundle and its digest no longer matches the block.
  * Edit the block to match and its signature no longer verifies.
  * Rewriting everything needs the private key. Someone who steals the whole
    machine has that key, so an attacker *with the key* can forge a fresh, valid
    chain. The defence is a copy of the head hash kept somewhere else: on paper, on
    a phone, in another office. `EvidenceLedger.contains_head` checks against it.
    Without an outside copy, no local ledger can detect that attack, and we say so.

The hashing is domain-separated (RFC 6962 style): leaves and inner nodes are hashed
with different prefixes, so an inner node can never be passed off as evidence.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .keys import SigningKey, verify as verify_signature

GENESIS_PREV = "0" * 64


def _h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(obj: Any) -> bytes:
    """Deterministic serialization so hashes are reproducible across hosts."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode()


def _leaf(value: str) -> str:
    return _h(b"\x00" + bytes.fromhex(value))


def _node(a: str, b: str) -> str:
    return _h(b"\x01" + bytes.fromhex(a) + bytes.fromhex(b))


class MerkleTree:
    """Merkle tree over 32-byte hex digests, with inclusion proofs."""

    def __init__(self, leaves: List[str]):
        self.leaves = leaves[:] or [_h(b"empty")]
        self.levels: List[List[str]] = [[_leaf(x) for x in self.leaves]]
        while len(self.levels[-1]) > 1:
            level = self.levels[-1]
            # an odd node is promoted, not duplicated: duplicating lets two different
            # leaf lists share a root (the CVE-2012-2459 trick)
            self.levels.append([_node(level[i], level[i + 1]) if i + 1 < len(level) else level[i]
                                for i in range(0, len(level), 2)])

    @property
    def root(self) -> str:
        return self.levels[-1][0]

    def proof(self, index: int) -> List[Tuple[str, str]]:
        """Inclusion proof: list of (sibling_hash, 'L'|'R')."""
        if not 0 <= index < len(self.leaves):
            raise IndexError("no such leaf")
        proof = []
        for level in self.levels[:-1]:
            sib = index ^ 1
            if sib < len(level):
                proof.append((level[sib], "R" if sib > index else "L"))
            index //= 2
        return proof

    @staticmethod
    def verify_proof(leaf: str, proof: List[Tuple[str, str]], root: str) -> bool:
        try:
            h = _leaf(leaf)
            for sib, side in proof:
                if side not in ("L", "R"):
                    return False
                h = _node(h, sib) if side == "R" else _node(sib, h)
        except (ValueError, TypeError):
            return False
        return h == root


@dataclass
class EvidenceBundle:
    alert: dict
    flow_record: dict
    packet_hashes: List[str]
    feature_vector: dict
    model_id: str
    model_version: str

    def payload(self) -> dict:
        return {
            "alert": self.alert,
            "flow": self.flow_record,
            "pkt_root": MerkleTree(self.packet_hashes).root,
            "features": self.feature_vector,
            "model": f"{self.model_id}@{self.model_version}",
        }

    def digest(self) -> str:
        return _h(canonical(self.payload()))

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "EvidenceBundle":
        return cls(**{k: d[k] for k in cls.__dataclass_fields__})


@dataclass
class Block:
    index: int
    ts: float
    prev_hash: str
    merkle_root: str
    bundle_digests: List[str]
    sensor_id: str
    public_key: str
    signature: str = ""

    def header(self) -> dict:
        return {"index": self.index, "ts": f"{self.ts:.6f}", "prev_hash": self.prev_hash,
                "merkle_root": self.merkle_root, "count": len(self.bundle_digests),
                "sensor_id": self.sensor_id, "public_key": self.public_key}

    def header_hash(self) -> str:
        return _h(canonical(self.header()))

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Block":
        return cls(**{k: d[k] for k in cls.__dataclass_fields__})


@dataclass
class Verdict:
    """Why a piece of evidence was accepted or refused, one check at a time."""
    checks: Dict[str, bool] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return bool(self.checks) and all(self.checks.values())

    @property
    def failed(self) -> List[str]:
        return [name for name, ok in self.checks.items() if not ok]


class EvidenceLedger:
    """Append-only, hash-chained, signed ledger of evidence bundles."""

    def __init__(self, sensor_id: str, key: Optional[SigningKey] = None, batch_size: int = 8,
                 blocks: Optional[List[Block]] = None):
        self.sensor_id = sensor_id
        self._key = key or SigningKey.generate()
        self.batch_size = batch_size
        self.blocks: List[Block] = blocks or []
        self._pending: List[EvidenceBundle] = []
        if not self.blocks:
            self._append(0.0, GENESIS_PREV, [])

    @property
    def public_key(self) -> str:
        return self._key.public_hex

    @property
    def head(self) -> str:
        return self.blocks[-1].header_hash()

    def _append(self, ts: float, prev: str, digests: List[str]) -> Block:
        blk = Block(len(self.blocks), ts, prev, MerkleTree(digests).root, digests,
                    self.sensor_id, self.public_key)
        blk.signature = self._key.sign(blk.header_hash().encode())
        self.blocks.append(blk)
        return blk

    def add(self, bundle: EvidenceBundle, ts: float) -> Optional[Block]:
        self._pending.append(bundle)
        return self.seal(ts) if len(self._pending) >= self.batch_size else None

    def seal(self, ts: float) -> Optional[Block]:
        """Close the current batch into a signed, chained block."""
        if not self._pending:
            return None
        digests = [b.digest() for b in self._pending]
        self._pending = []
        return self._append(ts, self.head, digests)

    # ---- proofs --------------------------------------------------------------
    def locate(self, digest: str) -> Optional[Tuple[int, int]]:
        for blk in reversed(self.blocks):
            if digest in blk.bundle_digests:
                return blk.index, blk.bundle_digests.index(digest)
        return None

    def bundle_proof(self, block_index: int, bundle_index: int) -> dict:
        """Everything an outsider needs to check one bundle without our software."""
        if not 0 < block_index < len(self.blocks):
            raise IndexError("no such evidence block")
        blk = self.blocks[block_index]
        return {"block_index": block_index, "bundle_index": bundle_index,
                "bundle_digest": blk.bundle_digests[bundle_index],
                "proof": MerkleTree(blk.bundle_digests).proof(bundle_index),
                "merkle_root": blk.merkle_root, "header": blk.header(),
                "header_hash": blk.header_hash(), "signature": blk.signature}

    def verify_bundle_proof(self, record: dict) -> bool:
        """Check a proof record against OUR block, never against a root it brings along."""
        try:
            blk = self.blocks[record["block_index"]]
            return (record["block_index"] > 0
                    and record.get("merkle_root", blk.merkle_root) == blk.merkle_root
                    and MerkleTree.verify_proof(record["bundle_digest"], record["proof"],
                                                blk.merkle_root))
        except (KeyError, IndexError, TypeError):
            return False

    # ---- verification --------------------------------------------------------
    def verify_block(self, i: int) -> Verdict:
        if not 0 <= i < len(self.blocks):
            return Verdict({"block_exists": False})
        blk = self.blocks[i]
        try:
            root_ok = blk.merkle_root == MerkleTree(blk.bundle_digests).root
        except (ValueError, TypeError):
            root_ok = False
        prev = GENESIS_PREV if i == 0 else self.blocks[i - 1].header_hash()
        return Verdict({
            "merkle_root": root_ok,
            "chain_link": blk.prev_hash == prev and blk.index == i,
            # our own key, not the one written in the block: a forger would write theirs
            "signature": blk.public_key == self.public_key and verify_signature(
                self.public_key, blk.header_hash().encode(), blk.signature)})

    def verify_chain(self) -> Tuple[bool, Optional[int]]:
        """Return (ok, first_broken_index)."""
        for i in range(len(self.blocks)):
            if not self.verify_block(i).ok:
                return False, i
        return True, None

    def verify_bundle(self, bundle: EvidenceBundle, block_index: int, bundle_index: int) -> Verdict:
        """Recompute everything from the stored bundle. Nothing is taken on trust."""
        v = Verdict()
        try:
            digest = bundle.digest()
            v.checks["contents_match"] = (block_index > 0 and
                                          self.blocks[block_index].bundle_digests[bundle_index] == digest)
        except (IndexError, ValueError, TypeError):
            v.checks["contents_match"] = False
        v.checks.update(self.verify_block(block_index).checks)
        v.checks["whole_chain"] = self.verify_chain()[0]
        return v

    def contains_head(self, head_hash: str) -> bool:
        """Was this fingerprint, written down earlier by someone else, ever our head?

        False means history was rewritten since they wrote it down, even if the chain
        we have now is perfectly self-consistent.
        """
        return any(b.header_hash() == head_hash for b in self.blocks)

    def summary(self) -> dict:
        ok, broken = self.verify_chain()
        return {"sensor_id": self.sensor_id, "blocks": len(self.blocks),
                "sealed_bundles": sum(len(b.bundle_digests) for b in self.blocks),
                "pending": len(self._pending), "chain_intact": ok, "first_broken_block": broken,
                "head": self.head, "public_key": self.public_key}
