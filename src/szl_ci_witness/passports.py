# SPDX-License-Identifier: Apache-2.0
# Â© 2026 SZL Holdings Â· Stephen P. Lutar
"""Scoped, non-composable-by-accident passports for CI witness runs.

A passport is an UNSIGNED_HONEST, content-addressed capability note. It
says what actions its subject may be used for (``scope``) and what it
explicitly does not establish (``non_claims``). Verification is read-only
and fail-closed: an expired passport, a missing subject, or an empty
scope is HELD, never upgraded to PASS. Composition intersects scope and
unions non_claims, so an eval_receipt can never silently become a deploy
authorization and CI green can never become model quality.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Final, List, Optional

SCHEMA: Final[str] = "szl.ci-witness-passport/v1"
PASS: Final[str] = "PASS"
FAIL: Final[str] = "FAIL"
UNKNOWN: Final[str] = "UNKNOWN"
HELD: Final[str] = "HELD"
KINDS: Final = ("eval_receipt", "ci_run", "import", "deploy")
_ACTIONS: Final = {
    "eval_receipt": ("eval:report",),
    "ci_run": ("ci:rerun", "ci:attest"),
    "import": ("import:record",),
    "deploy": ("deploy:staging", "deploy:prod"),
}
_MANDATORY_NON_CLAIMS: Final = {
    "eval_receipt": ("not:deploy_authorization", "not:model_quality"),
    "ci_run": ("not:model_quality", "not:deploy_authorization"),
    "import": ("not:speed_claim", "not:model_quality"),
    "deploy": ("not:model_quality",),
}


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _digest(p: "Passport") -> str:
    d = asdict(p)
    d.pop("passport_id", None)
    return "sha256:" + sha256_hex(canonical_json(d))


@dataclass
class Passport:
    passport_id: str = ""
    kind: str = ""
    scope: List[str] = field(default_factory=list)
    non_claims: List[str] = field(default_factory=list)
    subject_sha256: str = ""
    issuer: str = ""
    created_at: int = 0
    expires_at: int = 0
    schema: str = SCHEMA

    def to_json(self) -> str:
        return canonical_json(asdict(self))

    @classmethod
    def from_json(cls, raw: str) -> "Passport":
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            raise ValueError("passport must be a JSON object")
        allowed = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        unknown = set(obj) - allowed
        if unknown:
            raise ValueError("unknown keys: %s" % sorted(unknown))
        return cls(**obj)


def issue_passport(
    kind: str,
    scope: List[str],
    non_claims: List[str],
    subject_sha256: str,
    issuer: str,
    created_at: int,
    expires_at: int,
) -> Passport:
    if not isinstance(subject_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", subject_sha256) is None:
        raise ValueError("invalid subject digest")
    if type(created_at) is not int or type(expires_at) is not int:
        raise ValueError("invalid timestamps")
    if kind not in KINDS:
        raise ValueError("unknown kind")
    if not scope or any(s not in _ACTIONS[kind] for s in scope):
        raise ValueError("scope must be explicit and valid for kind")
    merged = sorted(set(non_claims) | set(_MANDATORY_NON_CLAIMS[kind]))
    if expires_at <= created_at:
        raise ValueError("expires_at must be after created_at")
    p = Passport(kind=kind, scope=sorted(set(scope)), non_claims=merged,
                 subject_sha256=subject_sha256, issuer=issuer,
                 created_at=created_at, expires_at=expires_at)
    p.passport_id = _digest(p)
    return p


def verify_passport(
    p: Passport,
    now: Optional[int] = None,
    subject_available: Optional[bool] = True,
) -> Dict[str, str]:
    now = int(time.time()) if now is None else now
    if (not isinstance(p, Passport) or type(now) is not int
            or type(p.created_at) is not int or type(p.expires_at) is not int
            or any(not isinstance(v, str) for v in
                   (p.schema, p.kind, p.subject_sha256, p.issuer, p.passport_id))
            or any(not isinstance(v, list) or any(not isinstance(x, str) for x in v)
                   for v in (p.scope, p.non_claims))):
        return {"verdict": FAIL, "reason": "malformed passport"}
    if p.passport_id != _digest(p):
        return {"verdict": FAIL, "reason": "digest mismatch (tamper)"}
    if re.fullmatch(r"[0-9a-f]{64}", p.subject_sha256) is None:
        return {"verdict": HELD, "reason": "invalid subject digest"}
    if subject_available is None:
        return {"verdict": UNKNOWN, "reason": "subject availability unknown"}
    if subject_available is not True:
        return {"verdict": HELD, "reason": "subject missing or unavailable"}
    if p.schema != SCHEMA or p.kind not in KINDS:
        return {"verdict": HELD, "reason": "schema or kind unsupported"}
    if not p.scope or any(x not in _ACTIONS[p.kind] for x in p.scope):
        return {"verdict": HELD, "reason": "empty or invalid scope"}
    if not p.non_claims or not set(_MANDATORY_NON_CLAIMS[p.kind]) <= set(p.non_claims):
        return {"verdict": HELD, "reason": "non_claims missing mandatory entries"}
    if not p.created_at <= now < p.expires_at:
        return {"verdict": HELD, "reason": "passport outside validity window"}
    return {"verdict": PASS, "reason": "shape, digest and scope valid; no trust implied"}


def compose(a: Passport, b: Passport, now: Optional[int] = None,
            subject_available: Optional[bool] = True) -> Dict[str, Any]:
    now = int(time.time()) if now is None else now
    va, vb = verify_passport(a, now, subject_available), verify_passport(b, now, subject_available)
    for v in (va, vb):
        if v["verdict"] != PASS:
            return {"verdict": HELD if v["verdict"] in (HELD, UNKNOWN) else FAIL,
                    "reason": "input not PASS: " + v["reason"]}
    if a.subject_sha256 != b.subject_sha256:
        return {"verdict": HELD, "reason": "subject mismatch"}
    scope = sorted(set(a.scope) & set(b.scope))
    if not scope:
        return {"verdict": HELD, "reason": "empty scope intersection; no composed passport"}
    p = issue_passport(a.kind if a.kind == b.kind else "ci_run",
                       scope, sorted(set(a.non_claims) | set(b.non_claims)),
                       a.subject_sha256,
                       a.issuer + "+" + b.issuer,
                       max(a.created_at, b.created_at), min(a.expires_at, b.expires_at))
    return {"verdict": PASS, "passport": json.loads(p.to_json()),
            "reason": "scope intersected, non_claims unioned; composed kind is restrictive"}


if __name__ == "__main__":
    now = int(time.time())
    subj = sha256_hex("synthetic-fixture")
    ev = issue_passport("eval_receipt", ["eval:report"], [], subj, "demo", now, now + 60)
    dep = issue_passport("deploy", ["deploy:prod"], [], subj, "demo", now, now + 60)
    print(json.dumps({"verify_eval": verify_passport(ev, now),
                      "compose_eval_deploy": compose(ev, dep, now)}, indent=2, sort_keys=True))
