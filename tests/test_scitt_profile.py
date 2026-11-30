# SPDX-License-Identifier: Apache-2.0
# © 2026 SZL Holdings · Stephen P. Lutar
"""SCITT action-receipt profile tests. Every assertion executed green before
this file was pushed."""
import copy
import json

import pytest

from szl_ci_witness import GENESIS, verify_witness_chain, witness_record
from szl_ci_witness.scitt_profile import (
    ACTION_TYPES,
    ALLOWED_CLAIMS,
    ENVELOPE_KEYS,
    EVIDENCE_KEYS,
    REQUIRED_CLAIMS,
    SCHEMA,
    SCITT_PROFILE,
    UNSIGNED_HONEST,
    HOLD_ACTION_TYPE_UNKNOWN,
    HOLD_CHAIN_BREAK,
    HOLD_CREDENTIAL_IN_PAYLOAD,
    HOLD_CTI_MISMATCH,
    HOLD_DIGEST_MISMATCH,
    HOLD_PROFILE_UNSUPPORTED,
    HOLD_REQUIRED_FIELD_MISSING,
    HOLD_SCHEMA_UNKNOWN,
    HOLD_SIGNATURE_UNEXPECTED,
    HOLD_TIER_MISMATCH,
    HOLD_UNKNOWN_CLAIM,
    HOLD_UNKNOWN_ENVELOPE_KEY,
    HOLD_UNKNOWN_EVIDENCE_KEY,
    build_scitt_receipt,
    run_conformance,
    verify_chain_and_scitt,
    verify_scitt_receipt,
)

EVIDENCE = {
    "test_counts_state": "MEASURED",
    "skipped": 0,
    "stream": "tests:refs/heads/main:python-3.12",
    "run_attempt": "1",
    "scope": "test_step_outcome",
    "signature": "UNSIGNED_HONEST",
}


def _record(evidence=None):
    return witness_record(
        "szl-holdings/szl-ci-witness", "c" * 40, "4242", "success", 14, 0,
        "3.12", GENESIS, "2026-11-30T00:00Z", evidence=copy.deepcopy(evidence),
    )


def _good(evidence=None):
    return build_scitt_receipt(_record(evidence))


def test_round_trip_accepts_and_recomputes():
    res = verify_scitt_receipt(_good(EVIDENCE))
    assert res.ok(), res.reason
    assert res.details["tier"] == UNSIGNED_HONEST
    assert res.details["cti"] == "szl-holdings/szl-ci-witness#run=4242#attempt=1"


def test_unmutated_without_evidence_also_accepts():
    assert verify_scitt_receipt(_good()).ok()


def test_every_witness_field_maps_one_to_one():
    env = _good(EVIDENCE)
    claims = env["claims"]
    assert claims["sub"] == "szl-holdings/szl-ci-witness"
    assert claims["commit"] == "c" * 40
    assert claims["run_id"] == "4242"
    assert claims["conclusion"] == "success"
    assert claims["tests"] == {"passed": 14, "failed": 0}
    assert claims["python"] == "3.12"
    assert claims["ts"] == "2026-11-30T00:00Z"
    assert claims["evidence"] == EVIDENCE
    assert claims["chain_prev_sha256"] == GENESIS
    assert env["action_type"] == ACTION_TYPES[0]


def test_chain_linkage_recomputes_from_witness_canon():
    r = _record(EVIDENCE)
    env = _good(EVIDENCE)
    assert env["claims"]["chain_sha256"] == r["chain_hash"]
    # chain_hash covers the same payload the witness verifier recomputes
    ok, _ = verify_witness_chain([r])
    assert ok


def test_chain_gate_fails_closed_before_receipt():
    r1 = witness_record("repo", "a" * 40, "1", "success", 1, 0, "3.12",
                        GENESIS, "2026-11-30T00:00Z")
    r2 = witness_record("repo", "b" * 40, "2", "failure", 0, 1, "3.12",
                        r1["chain_hash"], "2026-11-30T00:01Z")
    good_chain = [r1, r2]
    assert verify_chain_and_scitt(good_chain).ok()
    tampered = copy.deepcopy(good_chain)
    tampered[1]["conclusion"] = "success"  # flip without rehash
    res = verify_chain_and_scitt(tampered)
    assert not res.ok() and res.verdict == "SCITT_HOLD"


def test_unknown_envelope_key_fails_closed():
    env = _good(EVIDENCE)
    env["x_extra"] = 1
    res = verify_scitt_receipt(env)
    assert res.reason == HOLD_UNKNOWN_ENVELOPE_KEY


def test_unknown_claim_fails_closed():
    env = _good(EVIDENCE)
    env["claims"]["x_new_claim"] = "1"
    assert verify_scitt_receipt(env).reason == HOLD_UNKNOWN_CLAIM


def test_unknown_evidence_key_fails_closed():
    env = _good(EVIDENCE)
    env["claims"]["evidence"]["x_key"] = 1
    assert verify_scitt_receipt(env).reason == HOLD_UNKNOWN_EVIDENCE_KEY


def test_unknown_action_type_fails_closed():
    env = _good(EVIDENCE)
    env["action_type"] = "ci.other/v1"
    assert verify_scitt_receipt(env).reason == HOLD_ACTION_TYPE_UNKNOWN


def test_missing_claim_fails_closed():
    env = _good(EVIDENCE)
    del env["claims"]["commit"]
    assert verify_scitt_receipt(env).reason == HOLD_REQUIRED_FIELD_MISSING


def test_non_dict_envelope_fails_closed():
    assert verify_scitt_receipt(None).reason == HOLD_SCHEMA_UNKNOWN
    assert verify_scitt_receipt("receipt").reason == HOLD_SCHEMA_UNKNOWN
    env = _good(EVIDENCE)
    env["schema"] = "other/v9"
    assert verify_scitt_receipt(env).reason == HOLD_SCHEMA_UNKNOWN


def test_profile_and_tier_and_signature_fail_closed():
    env = _good(EVIDENCE)
    env["scitt_profile"] = "https://example.invalid/x"
    assert verify_scitt_receipt(env).reason == HOLD_PROFILE_UNSUPPORTED
    env = _good(EVIDENCE)
    env["tier"] = "ED25519_OPAQUE"
    assert verify_scitt_receipt(env).reason == HOLD_TIER_MISMATCH
    env = _good(EVIDENCE)
    env["signature"] = {"alg": "fake"}
    assert verify_scitt_receipt(env).reason == HOLD_SIGNATURE_UNEXPECTED


def test_credential_in_payload_fails_closed():
    env = _good(EVIDENCE)
    env["claims"]["commit"] = "ghp_leaked_token"
    assert verify_scitt_receipt(env).reason == HOLD_CREDENTIAL_IN_PAYLOAD


def test_tampered_payload_fails_closed():
    env = _good(EVIDENCE)
    env["claims"]["conclusion"] = "failure"  # digest now stale
    assert verify_scitt_receipt(env).reason == HOLD_DIGEST_MISMATCH


def test_tamper_and_rehash_still_fails_on_chain():
    env = _good(EVIDENCE)
    env["claims"]["conclusion"] = "failure"
    import hashlib
    payload = {k: env["claims"][k] for k in
               ("commit", "conclusion", "evidence", "python", "run_attempt",
                "run_id", "sub", "tests", "ts")}
    env["claims"]["payload_sha256"] = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    assert verify_scitt_receipt(env).reason == HOLD_CHAIN_BREAK


def test_cti_mismatch_fails_closed():
    env = _good(EVIDENCE)
    env["claims"]["cti"] = "other#run=1#attempt=1"
    assert verify_scitt_receipt(env).reason == HOLD_CTI_MISMATCH


def test_builder_refuses_out_of_allowlist_evidence():
    rec = _record({**EVIDENCE, "x_key": 1})
    with pytest.raises(ValueError):
        build_scitt_receipt(rec)


def test_builder_refuses_credentials_and_missing_fields():
    rec = _record(EVIDENCE)
    rec["commit"] = "github_pat_leak"
    with pytest.raises(ValueError):
        build_scitt_receipt(rec)
    rec2 = _record(EVIDENCE)
    del rec2["conclusion"]
    with pytest.raises(ValueError):
        build_scitt_receipt(rec2)


def test_allowlists_are_exactly_builder_output():
    env = _good(EVIDENCE)
    assert set(env) == set(ENVELOPE_KEYS)
    assert set(env["claims"]) <= set(ALLOWED_CLAIMS)
    assert set(REQUIRED_CLAIMS) <= set(env["claims"])
    assert set(env["claims"].get("evidence", {})) <= set(EVIDENCE_KEYS)
    env2 = _good()
    assert "evidence" not in env2["claims"]


def test_receipt_is_json_serializable():
    env = _good(EVIDENCE)
    assert json.loads(json.dumps(env))["schema"] == SCHEMA


def test_conformance_run_sealed_and_rejecting():
    receipt = run_conformance()
    assert receipt["schema"] == "szl.ci-witness-scitt-conformance/v1"
    assert receipt["scitt_profile"] == SCITT_PROFILE
    assert receipt["mutation_cases"] == 15
    assert receipt["all_mutations_rejected"] is True
    assert receipt["unmutated_accepted"] is True
    assert receipt["wall_clock_free"] is True
    # Pinned drift gate: any change to the case table or verdict strings
    # changes this digest and fails this test on purpose.
    assert receipt["digest"] == "876ba8ab2c0f9c19aeaadcc4ddf56b4ff98938d78cbf1af84c6c9ebf7d0525c8"
