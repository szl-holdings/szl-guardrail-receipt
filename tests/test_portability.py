# SPDX-License-Identifier: Apache-2.0
"""Tests for the additive FA4/TK portability shim (kernel verdicts only)."""
from __future__ import annotations

import base64
import hashlib
import json

import pytest

from szl_guardrail_receipt import portability as P
from szl_guardrail_receipt import receipt as R
from szl_guardrail_receipt import verify as V
from szl_guardrail_receipt._sign import PAYLOAD_TYPE
from szl_guardrail_receipt.guardrail import LAMBDA_LABEL, RuleBasedGuardrail


@pytest.fixture(scope="module")
def records():
    return P.build_chain()


@pytest.fixture(scope="module")
def report(records):
    return P.verify_receipts(records)


def test_schema_and_admission_honest():
    rep = P.portability_report()
    assert rep["schema"] == P.PORTABILITY_SCHEMA
    assert rep["production_admission"] == "NOT_EVALUATED"


def test_chain_length_and_head(records, report):
    assert len(records) == len(P.PROBE_TEXTS) == 10
    assert report["ok"] is True
    assert report["head"] == P.decision_bodies(records)[-1]["digest"]


def test_digest_deterministic_across_builds():
    assert P.chain_digest(P.build_chain()) == P.chain_digest(P.build_chain())


def test_chain_bytes_timestamp_free(records):
    bodies = P.decision_bodies(records)
    for i, b in enumerate(bodies):
        assert b["ts"] == P.FIXED_TS_BASE + i
        assert records[i]["ts"] == b["ts"]


def test_unsigned_honest_no_fake_signature(records):
    for r in records:
        env = r["envelope"]
        assert env["signed"] is False
        assert env["signatures"] == []
        assert "UNSIGNED" in env["honesty"]
        assert env["payloadType"] == PAYLOAD_TYPE


def test_lambda_label_untouched(records):
    assert P.LAMBDA_STATUS == LAMBDA_LABEL
    for b in P.decision_bodies(records):
        assert b["lambda"]["label"] == LAMBDA_LABEL


def test_energy_never_fabricated(records):
    for b in P.decision_bodies(records):
        assert b["energy"]["joules"] is None
        assert b["energy"]["label"] == "UNAVAILABLE"


def test_kernel_verifier_structural_only(records):
    res = V.verify_records_assurance(records)
    assert res.ok is True
    assert res.assurance == getattr(V, "ASSURANCE_STRUCTURAL_ONLY", "structural-only")


def test_kernel_compat_verify_records(records):
    ok, lines = V.verify_records(records)
    assert ok is True
    assert any("STRUCTURAL-ONLY" in ln for ln in lines)


def test_verdicts_match_kernel_recompute(records):
    guard = RuleBasedGuardrail()
    for i, b in enumerate(P.decision_bodies(records)):
        v = guard.check(P.PROBE_TEXTS[i])
        assert b["decision"] == ("allow" if v.allowed else "deny")
        assert b["honest_blocked"] is (not v.allowed)
        assert b["guardrail"]["reason"] == v.reason
        assert b["guardrail"]["categories"] == v.categories
        assert b["lambda"]["score"] == v.lambda_score


def test_payload_is_canonical_bytes_of_body(records):
    for r in records:
        body = R.decode_decision(r)
        raw = base64.b64decode(r["envelope"]["payload"], validate=True)
        assert raw == P.canon(body)
        assert P.strict_loads(raw) == body


def test_chain_links_and_digests_recompute(records):
    bodies = P.decision_bodies(records)
    for i, b in enumerate(bodies):
        assert b["seq"] == i
        assert b["prev"] == (P.ZERO_HASH if i == 0 else bodies[i - 1]["digest"])
        assert b["digest"] == R.body_digest(b)
        assert b["payload_digest"] == R.input_digest(P.PROBE_TEXTS[i])


def test_fail_closed_on_tampered_payload(records):
    import copy

    bad = copy.deepcopy(records)
    env = bad[3]["envelope"]
    raw = bytearray(base64.b64decode(env["payload"]))
    raw[10] ^= 0x01
    env["payload"] = base64.b64encode(bytes(raw)).decode("ascii")
    with pytest.raises(ValueError):
        P.verify_receipts(bad)


def test_fail_closed_on_broken_chain_link(records):
    import copy

    bad = copy.deepcopy(records)
    body = R.decode_decision(bad[5])
    body["prev"] = P.ZERO_HASH  # lie about the chain link
    raw = P.canon(body)
    bad[5]["envelope"]["payload"] = base64.b64encode(raw).decode("ascii")
    with pytest.raises(ValueError):
        P.verify_receipts(bad)


def test_fail_closed_on_short_chain(records):
    with pytest.raises(ValueError):
        P.verify_receipts(records[:-1])


def test_strict_canon_rejects_nonfinite_and_dupes():
    with pytest.raises(ValueError):
        P.canon(float("nan"))
    with pytest.raises(ValueError):
        P.canon(float("-inf"))
    with pytest.raises(ValueError):
        P.strict_loads('{"x":1,"x":2}')
    with pytest.raises(ValueError):
        P.strict_loads("Infinity")


def test_self_hash_matches_file_bytes():
    with open(P.__file__, "rb") as fh:
        assert P.self_hash() == hashlib.sha256(fh.read()).hexdigest()


def test_relpath_is_posix_and_run_relative():
    rel = P.self_relpath()
    assert chr(92) not in rel
    assert rel.endswith("portability.py")


def test_probe_engines_ten_controls_all_pass():
    engines = P.probe_engines()
    assert len(engines) == 10
    assert all(p for _, p in engines), [n for n, p in engines if not p]


def test_probe_machine_number_or_unavailable():
    m = P.probe_machine()
    assert (isinstance(m, int) and m > 0) or m == "UNAVAILABLE"


def test_report_shape(records):
    rep = P.portability_report()
    assert rep["chain"]["count"] == 10
    assert rep["chain"]["chain_digest"] == P.chain_digest(records)
    assert len(rep["probe_engines"]) == 10
    assert set(rep) >= {
        "schema",
        "module_relpath",
        "self_hash",
        "production_admission",
        "lambda_status",
        "chain",
        "probe_engines",
        "probe_machine",
    }
