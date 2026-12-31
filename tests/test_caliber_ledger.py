"""CALIBER conformal calibrator + WIRESEAL evidence ledger."""
import copy
import random
import stat

from halfsight.caliber import ConformalCalibrator
from halfsight.evidence import EvidenceBundle, EvidenceLedger, MerkleTree, SigningKey


def test_conformal_coverage_tracks_nominal():
    rng = random.Random(0)
    # continuous TP scores for one class; coverage should track 1 - alpha
    samples = [("c2", rng.random(), 0.0) for _ in range(400)]
    cal, test = samples[:200], samples[200:]
    cc = ConformalCalibrator(alpha=0.10).fit(cal)
    cov = cc.coverage(test)["c2"]
    assert 0.80 <= cov <= 1.0


def _bundle(i):
    return EvidenceBundle({"id": i}, {"f": i}, [f"{i:064x}"], {"x": i}, "m", "1")


def _ledger(n=10, blocks=1):
    led = EvidenceLedger("sensor", batch_size=100)
    for b in range(blocks):
        for i in range(n):
            led.add(_bundle(b * n + i), float(b))
        led.seal(float(b + 1))
    return led


def test_merkle_proofs_hold_for_every_leaf_and_size():
    for n in range(1, 18):
        leaves = [f"{i:064x}" for i in range(n)]
        t = MerkleTree(leaves)
        for i in range(n):
            assert MerkleTree.verify_proof(leaves[i], t.proof(i), t.root)
            assert not MerkleTree.verify_proof(f"{99:064x}", t.proof(i), t.root)


def test_duplicating_the_last_leaf_changes_the_root():
    a, b, c = (f"{i:064x}" for i in range(3))
    assert MerkleTree([a, b, c]).root != MerkleTree([a, b, c, c]).root     # CVE-2012-2459


def test_inner_node_cannot_pose_as_evidence():
    leaves = [f"{i:064x}" for i in range(4)]
    t = MerkleTree(leaves)
    inner = t.levels[1][0]
    assert not MerkleTree.verify_proof(inner, [(t.levels[1][1], "R")], t.root)


def test_clean_ledger_verifies():
    led = _ledger(blocks=3)
    assert led.verify_chain() == (True, None)
    assert led.verify_bundle(_bundle(12), 2, 2).ok


def test_editing_a_bundle_is_caught():
    led, b = _ledger(), _bundle(3)
    b.alert = {"id": 3, "severity": "low"}
    assert led.verify_bundle(b, 1, 3).failed == ["contents_match"]


def test_editing_a_bundle_and_its_digest_is_caught():
    led, b = _ledger(), _bundle(3)
    b.alert = {"id": 666}
    led.blocks[1].bundle_digests[3] = b.digest()
    assert "merkle_root" in led.verify_bundle(b, 1, 3).failed


def test_editing_everything_but_the_signature_is_caught():
    led, b = _ledger(), _bundle(3)
    b.alert = {"id": 666}
    blk = led.blocks[1]
    blk.bundle_digests[3] = b.digest()
    blk.merkle_root = MerkleTree(blk.bundle_digests).root
    assert led.verify_bundle(b, 1, 3).failed == ["signature", "whole_chain"]


def test_resigning_with_another_key_is_caught():
    led = _ledger()
    forger = SigningKey.generate()
    blk = led.blocks[1]
    blk.public_key = forger.public_hex
    blk.signature = forger.sign(blk.header_hash().encode())
    assert led.verify_chain() == (False, 1)


def test_deleting_a_block_is_caught():
    led = _ledger(blocks=3)
    del led.blocks[2]
    assert led.verify_chain() == (False, 2)


def test_full_rewrite_with_the_stolen_key_needs_an_outside_witness():
    """The honest limit: a thief who has the key makes a chain that verifies on its own.
    Only a fingerprint kept somewhere else gives it away."""
    key = SigningKey.generate()
    real = EvidenceLedger("s", key)
    real.add(_bundle(1), 1.0)
    real.seal(1.0)
    noted_on_paper = real.head
    forged = EvidenceLedger("s", key)
    forged.add(_bundle(2), 1.0)
    forged.seal(1.0)
    assert forged.verify_chain()[0]
    assert real.contains_head(noted_on_paper) and not forged.contains_head(noted_on_paper)


def test_proof_record_is_checked_against_our_block():
    led = _ledger()
    rec = led.bundle_proof(1, 4)
    assert led.verify_bundle_proof(rec)
    bad = copy.deepcopy(rec)
    bad["bundle_digest"] = f"{1:064x}"
    assert not led.verify_bundle_proof(bad)


def test_key_is_private_and_stable(tmp_path):
    path = tmp_path / "state" / "sensor.key"
    a, b = SigningKey.load_or_create(path), SigningKey.load_or_create(path)
    assert a.public_hex == b.public_hex
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_reply_range_holds_the_number_and_narrows_with_size():
    from halfsight.caliber import reply_range
    assert reply_range(0) == (0, 0)
    width = []
    for n in (500, 5_000, 50_000, 5_000_000):
        low, high = reply_range(n)
        assert 0 <= low <= n <= high
        width.append((high - low) / n)
    assert width[0] > width[1] > width[2] >= width[3]
