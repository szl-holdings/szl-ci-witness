# SPDX-License-Identifier: Apache-2.0
# © 2026 SZL Holdings · Stephen P. Lutar
"""SZL JSON profile of IETF SCITT AI-Agent Action Receipts for CI witness runs.

This module implements a JSON profile of IETF
``draft-noa-scitt-ai-agent-receipt-01`` (AI-Agent Action Receipts, Aug 2026,
Standards Track) layered on the szl-ci-witness hash-chained run record. An
AI agent (the CI witness) acts - it records a test-step outcome - and that
action is expressed as a SCITT-shaped claim set: issuer (``iss``), subject
(``sub``), a unique action identifier (``cti``), the action type, and the
signed content of the action. The draft's COSE profile is not implemented
here; this is a JSON profile carrying the same claim roles over the
existing witness chain, exactly like the estate AIR profile in
szl-evidence-core.

Deny-first verifier. Every claim the verifier accepts is listed in
ALLOWED_CLAIMS, every envelope key in ENVELOPE_KEYS, every action type in
ACTION_TYPES, and every evidence key in EVIDENCE_KEYS. Anything outside an
allowlist fails closed with a SCITT_HOLD_* verdict. Verification never
returns trust: an accepted envelope means the local shape, digests and
chain linkage recomputed exactly, nothing more.

Honesty boundary: receipts remain UNSIGNED_HONEST. This module does not
sign, does not implement COSE/CBOR, is not a transparency service, does
not appraise the CI environment, and never turns an accepted envelope into
a statement that a run or repository is trusted. A signature-shaped value
in the ``signature`` slot is rejected rather than interpreted.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Dict, Final, Tuple

from .witness import GENESIS, canon, verify_witness_chain

SCHEMA: Final[str] = "szl.ci-witness-scitt/v1"
SCITT_PROFILE: Final[str] = "https://datatracker.ietf.org/doc/draft-noa-scitt-ai-agent-receipt/"
CANON_PROFILE: Final[str] = "szl.canon/v1"
UNSIGNED_HONEST: Final[str] = "UNSIGNED_HONEST"

VER_ACCEPT: Final[str] = "SCITT_ACCEPT_DETAILS_ONLY"
VER_HOLD: Final[str] = "SCITT_HOLD"

HOLD_SCHEMA_UNKNOWN: Final[str] = "SCITT_HOLD_SCHEMA_UNKNOWN"
HOLD_PROFILE_UNSUPPORTED: Final[str] = "SCITT_HOLD_PROFILE_UNSUPPORTED"
HOLD_UNKNOWN_ENVELOPE_KEY: Final[str] = "SCITT_HOLD_UNKNOWN_ENVELOPE_KEY"
HOLD_UNKNOWN_CLAIM: Final[str] = "SCITT_HOLD_UNKNOWN_CLAIM"
HOLD_UNKNOWN_EVIDENCE_KEY: Final[str] = "SCITT_HOLD_UNKNOWN_EVIDENCE_KEY"
HOLD_ACTION_TYPE_UNKNOWN: Final[str] = "SCITT_HOLD_ACTION_TYPE_UNKNOWN"
HOLD_REQUIRED_FIELD_MISSING: Final[str] = "SCITT_HOLD_REQUIRED_FIELD_MISSING"
HOLD_NON_JSON_VALUE: Final[str] = "SCITT_HOLD_NON_JSON_VALUE"
HOLD_CREDENTIAL_IN_PAYLOAD: Final[str] = "SCITT_HOLD_CREDENTIAL_IN_PAYLOAD"
HOLD_CTI_MISMATCH: Final[str] = "SCITT_HOLD_CTI_MISMATCH"
HOLD_DIGEST_MISMATCH: Final[str] = "SCITT_HOLD_PAYLOAD_DIGEST_MISMATCH"
HOLD_CHAIN_BREAK: Final[str] = "SCITT_HOLD_CHAIN_BREAK"
HOLD_TIER_MISMATCH: Final[str] = "SCITT_HOLD_TIER_MISMATCH"
HOLD_SIGNATURE_UNEXPECTED: Final[str] = "SCITT_HOLD_SIGNATURE_UNEXPECTED"

# Envelope allowlist: exactly the keys build_scitt_receipt emits. Any other
# key fails closed with SCITT_HOLD_UNKNOWN_ENVELOPE_KEY. A new envelope key
# MUST be added here together with the builder round-trip regression test.
ENVELOPE_KEYS: Final[Tuple[str, ...]] = (
    "schema",
    "scitt_profile",
    "action_type",
    "canonicalization",
    "algorithm",
    "claims",
    "evidence_sha256",
    "tier",
    "signature",
)

ACTION_TYPES: Final[Tuple[str, ...]] = (
    "ci.test-run-witnessed/v1",
)

REQUIRED_CLAIMS: Final[Tuple[str, ...]] = (
    "iss",
    "sub",
    "cti",
    "commit",
    "run_id",
    "run_attempt",
    "conclusion",
    "tests",
    "python",
    "ts",
    "payload_sha256",
    "chain_prev_sha256",
    "chain_sha256",
)
# Claim allowlist: REQUIRED_CLAIMS plus the optional evidence block. Every
# claim the verifier accepts is listed here; an injected unknown claim
# fails closed with SCITT_HOLD_UNKNOWN_CLAIM.
ALLOWED_CLAIMS: Final[Tuple[str, ...]] = REQUIRED_CLAIMS + ("evidence",)

# Evidence allowlist: exactly the keys the witness record-junit path emits.
# An unknown evidence key fails closed with SCITT_HOLD_UNKNOWN_EVIDENCE_KEY.
EVIDENCE_KEYS: Final[Tuple[str, ...]] = (
    "test_counts_state",
    "skipped",
    "stream",
    "run_attempt",
    "scope",
    "signature",
)

# Credential fragments never allowed inside a receipt payload. A receipt is
# public evidence; a credential in it is a leak, not a field.
_CREDENTIAL_FRAGMENTS: Final[Tuple[str, ...]] = (
    "ghp_", "gho_", "ghu_", "ghs_", "github_pat_", "hf_", "sk-", "AKIA", "xoxb-", "Bearer ",
)


@dataclass(frozen=True)
class SCITTVerifyResult:
    """Local verification outcome; never a trust or appraisal result."""

    verdict: str
    reason: str
    details: Dict[str, Any]

    def ok(self) -> bool:
        return self.verdict == VER_ACCEPT


def _canon_strict(o: Any) -> str:
    """Strict canonical JSON: no default=str escape hatch for digests."""
    return json.dumps(o, sort_keys=True, separators=(",", ":"))


def _sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _json_safe(o: Any) -> bool:
    try:
        _canon_strict(o)
    except (TypeError, ValueError):
        return False
    return True


def _scan_credentials(o: Any) -> str | None:
    """Return the first credential fragment found in any string value."""
    if isinstance(o, str):
        for frag in _CREDENTIAL_FRAGMENTS:
            if frag in o:
                return frag
    elif isinstance(o, dict):
        for v in o.values():
            found = _scan_credentials(v)
            if found:
                return found
    elif isinstance(o, (list, tuple)):
        for v in o:
            found = _scan_credentials(v)
            if found:
                return found
    return None


def _payload_projection(claims: Dict[str, Any]) -> Dict[str, Any]:
    """The claim subset covered by payload_sha256."""
    keys = ("commit", "conclusion", "evidence", "python", "run_attempt",
            "run_id", "sub", "tests", "ts")
    return {k: claims[k] for k in keys if k in claims}


def _witness_projection(claims: Dict[str, Any]) -> Dict[str, Any]:
    """Rebuild the witness record payload the chain hash was computed over."""
    rec: Dict[str, Any] = {
        "repo": claims["sub"],
        "commit": claims["commit"],
        "run_id": str(claims["run_id"]),
        "conclusion": claims["conclusion"],
        "tests": claims["tests"],
        "python": claims["python"],
        "ts": claims["ts"],
    }
    if "evidence" in claims:
        rec["evidence"] = claims["evidence"]
    return rec


def build_scitt_receipt(record: Dict[str, Any]) -> Dict[str, Any]:
    """Project one witness chain record into a SCITT-shaped action receipt."""
    for key in ("repo", "commit", "run_id", "conclusion", "tests", "python",
                "ts", "prev_hash", "chain_hash"):
        if key not in record:
            raise ValueError(f"witness record is missing required field {key!r}")
    evidence = record.get("evidence")
    if evidence is not None:
        if not isinstance(evidence, dict):
            raise ValueError("evidence must be a dict when present")
        unknown = sorted(set(evidence) - set(EVIDENCE_KEYS))
        if unknown:
            raise ValueError(f"evidence has keys outside the allowlist: {unknown}")
    run_attempt = "1"
    if evidence is not None and "run_attempt" in evidence:
        run_attempt = str(evidence["run_attempt"])
    claims: Dict[str, Any] = {
        "iss": "szl-ci-witness",
        "sub": record["repo"],
        "cti": f"{record['repo']}#run={record['run_id']}#attempt={run_attempt}",
        "commit": record["commit"],
        "run_id": str(record["run_id"]),
        "run_attempt": run_attempt,
        "conclusion": record["conclusion"],
        "tests": record["tests"],
        "python": record["python"],
        "ts": record["ts"],
        "chain_prev_sha256": record["prev_hash"],
        "chain_sha256": record["chain_hash"],
    }
    if evidence is not None:
        claims["evidence"] = evidence
    if not _json_safe(claims):
        raise ValueError("claims contain a non-JSON value")
    leak = _scan_credentials(claims)
    if leak:
        raise ValueError(f"credential fragment {leak!r} refused in receipt claims")
    claims["payload_sha256"] = _sha256_hex(_canon_strict(_payload_projection(claims)))
    envelope: Dict[str, Any] = {
        "schema": SCHEMA,
        "scitt_profile": SCITT_PROFILE,
        "action_type": ACTION_TYPES[0],
        "canonicalization": CANON_PROFILE,
        "algorithm": "sha256",
        "claims": claims,
        "evidence_sha256": "sha256:" + _sha256_hex(_canon_strict(claims)),
        "tier": UNSIGNED_HONEST,
        "signature": None,
    }
    return envelope


def verify_scitt_receipt(
    envelope: object,
    *,
    strict_envelope: bool = True,
) -> SCITTVerifyResult:
    """Deny-first local verification of a SCITT-shaped witness receipt."""
    def hold(reason: str) -> SCITTVerifyResult:
        return SCITTVerifyResult(VER_HOLD, reason, {})

    if not isinstance(envelope, dict):
        return hold(HOLD_SCHEMA_UNKNOWN)
    if envelope.get("schema") != SCHEMA:
        return hold(HOLD_SCHEMA_UNKNOWN)
    if strict_envelope:
        unknown = sorted(set(envelope) - set(ENVELOPE_KEYS))
        if unknown:
            return hold(HOLD_UNKNOWN_ENVELOPE_KEY)
    if envelope.get("scitt_profile") != SCITT_PROFILE:
        return hold(HOLD_PROFILE_UNSUPPORTED)
    if envelope.get("action_type") not in ACTION_TYPES:
        return hold(HOLD_ACTION_TYPE_UNKNOWN)
    if envelope.get("tier") != UNSIGNED_HONEST:
        return hold(HOLD_TIER_MISMATCH)
    if envelope.get("signature") is not None:
        return hold(HOLD_SIGNATURE_UNEXPECTED)

    claims = envelope.get("claims")
    if not isinstance(claims, dict):
        return hold(HOLD_REQUIRED_FIELD_MISSING)
    unknown = sorted(set(claims) - set(ALLOWED_CLAIMS))
    if unknown:
        return hold(HOLD_UNKNOWN_CLAIM)
    missing = [k for k in REQUIRED_CLAIMS if k not in claims]
    if missing:
        return hold(HOLD_REQUIRED_FIELD_MISSING)
    if "evidence" in claims:
        if not isinstance(claims["evidence"], dict):
            return hold(HOLD_NON_JSON_VALUE)
        ev_unknown = sorted(set(claims["evidence"]) - set(EVIDENCE_KEYS))
        if ev_unknown:
            return hold(HOLD_UNKNOWN_EVIDENCE_KEY)
    if not _json_safe(claims):
        return hold(HOLD_NON_JSON_VALUE)
    for key in ("iss", "sub", "cti", "commit", "run_id", "run_attempt",
                "conclusion", "python", "ts"):
        if not isinstance(claims[key], str) or not claims[key]:
            return hold(HOLD_NON_JSON_VALUE)
    if not isinstance(claims["tests"], dict) or "passed" not in claims["tests"] or "failed" not in claims["tests"]:
        return hold(HOLD_NON_JSON_VALUE)
    leak = _scan_credentials(claims)
    if leak:
        return hold(HOLD_CREDENTIAL_IN_PAYLOAD)

    if claims["payload_sha256"] != _sha256_hex(_canon_strict(_payload_projection(claims))):
        return hold(HOLD_DIGEST_MISMATCH)
    witness_rec = _witness_projection(claims)
    recomputed = _sha256_hex(claims["chain_prev_sha256"] + canon(witness_rec))
    if claims["chain_sha256"] != recomputed:
        return hold(HOLD_CHAIN_BREAK)
    expected_cti = f"{claims['sub']}#run={claims['run_id']}#attempt={claims['run_attempt']}"
    if claims["cti"] != expected_cti:
        return hold(HOLD_CTI_MISMATCH)
    evidence_sha = "sha256:" + _sha256_hex(_canon_strict(claims))
    if envelope.get("evidence_sha256") != evidence_sha:
        return hold(HOLD_DIGEST_MISMATCH)
    return SCITTVerifyResult(VER_ACCEPT, "local shape, digests and chain linkage recomputed", {
        "cti": claims["cti"],
        "action_type": envelope["action_type"],
        "chain_sha256": claims["chain_sha256"],
        "tier": UNSIGNED_HONEST,
    })


def run_conformance() -> Dict[str, Any]:
    """Sealed negative-conformance run: every mutated receipt class must fail closed.

    Wall-clock-free: the receipt carries a digest of the case table only.
    """
    from .witness import witness_record

    base = witness_record(
        "szl-holdings/szl-ci-witness", "c" * 40, "4242", "success", 14, 0,
        "3.12", GENESIS, "2026-11-30T00:00Z",
        evidence={"test_counts_state": "MEASURED", "skipped": 0,
                  "stream": "tests:refs/heads/main:python-3.12",
                  "run_attempt": "1", "scope": "test_step_outcome",
                  "signature": "UNSIGNED_HONEST"},
    )
    good = build_scitt_receipt(base)

    def mutated(fn) -> Any:
        import copy
        env = copy.deepcopy(good)
        return fn(env)

    cases = [
        ("schema-unknown", lambda e: {**e, "schema": "other/v9"}, HOLD_SCHEMA_UNKNOWN),
        ("profile-unsupported", lambda e: {**e, "scitt_profile": "https://example.invalid/x"}, HOLD_PROFILE_UNSUPPORTED),
        ("action-type-unknown", lambda e: {**e, "action_type": "ci.other/v1"}, HOLD_ACTION_TYPE_UNKNOWN),
        ("envelope-key-unknown", lambda e: {**e, "extra_key": 1}, HOLD_UNKNOWN_ENVELOPE_KEY),
        ("claim-unknown", lambda e: {**e, "claims": {**e["claims"], "x_new_claim": "1"}}, HOLD_UNKNOWN_CLAIM),
        ("evidence-key-unknown", lambda e: {**e, "claims": {**e["claims"], "evidence": {**e["claims"]["evidence"], "x_key": 1}}}, HOLD_UNKNOWN_EVIDENCE_KEY),
        ("claim-missing", lambda e: {**e, "claims": {k: v for k, v in e["claims"].items() if k != "commit"}}, HOLD_REQUIRED_FIELD_MISSING),
        ("non-json-value", lambda e: {**e, "claims": {**e["claims"], "tests": {"passed": {1}, "failed": 0}}}, HOLD_NON_JSON_VALUE),
        ("credential-in-payload", lambda e: {**e, "claims": {**e["claims"], "commit": "ghp_leak"}}, HOLD_CREDENTIAL_IN_PAYLOAD),
        ("payload-digest-mismatch", lambda e: {**e, "claims": {**e["claims"], "conclusion": "failure"}}, HOLD_DIGEST_MISMATCH),
        ("chain-link-broken", lambda e: {**e, "claims": {**e["claims"], "chain_sha256": "0" * 64}}, HOLD_CHAIN_BREAK),
        ("cti-mismatch", lambda e: {**e, "claims": {**e["claims"], "cti": "other#run=1#attempt=1"}}, HOLD_CTI_MISMATCH),
        ("tier-fabricated", lambda e: {**e, "tier": "ED25519_OPAQUE"}, HOLD_TIER_MISMATCH),
        ("signature-unexpected", lambda e: {**e, "signature": {"alg": "fake"}}, HOLD_SIGNATURE_UNEXPECTED),
    ]

    rows = []
    all_rejected = True
    for name, fn, expected in cases:
        env = mutated(fn)
        res = verify_scitt_receipt(env)
        rejected = res.verdict == VER_HOLD and res.reason == expected
        all_rejected = all_rejected and rejected
        rows.append(f"{name}:{res.reason}:{'REJECTED' if rejected else 'LEAKED'}")
    # A broken chain-linkage mutation with a repaired payload digest must
    # still fail closed on the chain recompute (tamper + rehash attack).
    import copy
    evil = copy.deepcopy(good)
    evil["claims"]["conclusion"] = "failure"
    evil["claims"]["payload_sha256"] = _sha256_hex(_canon_strict(_payload_projection(evil["claims"])))
    res = verify_scitt_receipt(evil)
    chain_attack_rejected = res.reason == HOLD_CHAIN_BREAK
    all_rejected = all_rejected and chain_attack_rejected
    rows.append(f"tamper-and-rehash:{res.reason}:{'REJECTED' if chain_attack_rejected else 'LEAKED'}")
    # The unmutated envelope must verify.
    good_ok = verify_scitt_receipt(good).ok()
    rows.append(f"unmutated:{'OK' if good_ok else 'LEAKED'}:{'REJECTED' if not good_ok else 'ACCEPTED'}")
    digest = _sha256_hex("\n".join(rows))
    return {
        "schema": "szl.ci-witness-scitt-conformance/v1",
        "scitt_profile": SCITT_PROFILE,
        "mutation_cases": len(cases) + 1,
        "all_mutations_rejected": all_rejected,
        "unmutated_accepted": good_ok,
        "digest": digest,
        "wall_clock_free": True,
        "payload_note": "digest-sealed; no raw envelope carried",
    }


def verify_chain_and_scitt(records: list) -> SCITTVerifyResult:
    """Verify the witness chain first, then the terminal record's receipt.

    The SCITT envelope is only meaningful on top of a valid chain; a broken
    chain fails closed before any receipt claim is examined.
    """
    ok, detail = verify_witness_chain(records)
    if not ok:
        return SCITTVerifyResult(VER_HOLD, detail, {})
    return verify_scitt_receipt(build_scitt_receipt(records[-1]))
