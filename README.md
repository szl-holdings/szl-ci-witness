# szl-ci-witness

<!-- szl:header v1 -->
<!-- Native identity: szl-brand@4309f6fce89179331b0b3ed8c99494e76c5be256; Orbit v2 icon. -->
<p>
  <a href="https://github.com/szl-holdings">
    <img src="https://raw.githubusercontent.com/szl-holdings/szl-brand/4309f6fce89179331b0b3ed8c99494e76c5be256/kit/logos/orbit-v2/suite/szl-icon-32.svg" alt="SZL Holdings — Orbit v2" width="32" height="32" />
  </a>
</p>

**Control before action. Evidence after.**

[Product](https://a-11-oy.com) · [Proof](https://a11oy.net) · [GitHub organization](https://github.com/szl-holdings)
<!-- /szl:header -->

[![PyPI](https://img.shields.io/pypi/v/szl-ci-witness)](https://pypi.org/project/szl-ci-witness/) [![Python](https://img.shields.io/pypi/pyversions/szl-ci-witness)](https://pypi.org/project/szl-ci-witness/) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/szl-holdings/szl-ci-witness/badge)](https://scorecard.dev/viewer/?uri=github.com/szl-holdings/szl-ci-witness)

CI as witness. Each witnessed non-PR workflow run appends one hash-chained receipt to
`ci-witness.jsonl`: repo, commit, run id, conclusion, test counts, python
version, timestamp — chained to the previous run. Anyone can recompute the
chain offline. Regressions and fixes are detected from the linkage, not from
dashboards.

## Scope and data boundary

Redirect security verification uses synthetic-only negative fixtures, without contacting a provider or handling real secrets. The recorded scope is test-step outcome, not an assertion that every workflow job succeeded.

## Why

The next run restores the preceding Actions artifact, verifies its hashes
and terminal run provenance, and appends measured JUnit test outcomes.
Changing existing content without rehashing fails verification. Failures
are recorded as well as successes.

## Usage in any repo

Use the SHA-pinned, complete pattern in `.github/workflows/tests.yml`.
It grants only `contents: read` and `actions: read`, serializes runs per
workflow/ref, separates Python-version streams, and retains artifacts for
90 days. `queue: max` retains up to 100 pending runs rather than replacing
the single pending run under the default concurrency behavior. Consumer
repositories must pin this package to an exact reviewed
commit. Pull requests and tag dispatches run tests but do not publish
trusted branch history.

For each non-PR run:

1. Set `WITNESS_STREAM` to `workflow-name:refs/heads/branch:python-X.Y`.
2. Restore using `python -m szl_ci_witness.github_artifacts` with the scoped
   Actions token in `GH_TOKEN`; retain the step's `artifact_name` output.
3. Run pytest with `--junitxml=test-results.xml`.
4. Use `python -m szl_ci_witness.witness record-junit --conclusion` with the
   test step's actual outcome, including when tests fail.
5. Verify and upload `ci-witness.jsonl` plus `test-results.xml` using the
   restore step's artifact name, even after test failures.

The recorded scope is **test-step outcome**, not an assertion that every
workflow job succeeded. Never substitute guessed counts or a dashboard
color for the JUnit report. The legacy `record` command accepts caller
counts; `record-junit` is the measured CI path.

### Artifact redirect security

GitHub Actions artifact downloads can redirect from the GitHub API to an
external HTTPS object-storage host. The witness fetcher **requires HTTPS** on
each redirect, refuses user-info URLs and nonstandard/invalid ports, and drops
its GitHub Authorization header when the destination origin changes.
A same-host HTTPS-to-HTTP redirect is denied rather than followed with or
without a token. Synthetic negative fixtures verify these invariants without
contacting a provider or handling real secrets. Redirect safety does not make
an artifact genuine: the original run identity, attempt, archive member and
terminal hash-chain checks still apply. Receipts remain **UNSIGNED_HONEST**.

This policy follows Python's urllib redirect semantics and the OWASP
recommendation to validate redirect schemes and origins. It does not grant
permission to broaden network egress or treat the CI witness as a release
signer.

`record` reads `GITHUB_REPOSITORY`, `GITHUB_SHA`, `GITHUB_RUN_ID` from the
Actions environment by default. The chain file commits or uploads as an
artifact — either way it is verifiable:

```bash
python -m szl_ci_witness.witness verify    # linkage recompute
python -m szl_ci_witness.witness summary   # runs, green/red, regressions, fixes
```

## Verified behavior (pre-push, 2026-09-04)

A four-run synthetic chain (green, green, red, green) yields exactly
`regressions: [102]` and `fixes: [103]`; flipping one recorded conclusion
without re-hashing invalidates the whole chain; an empty chain fails closed.
Persistence tests restore ZIP fixtures, preserve predecessor bytes, and
reject mismatched repositories, branches, workflows, terminal source
commits, expired predecessors, and API failures. Missing test reports cannot
produce successful measured counts.

## Trust boundary

GitHub artifact storage is retention-bounded, not a permanent independent
witness. When the latest matching artifact is expired or the API fails,
restoration fails closed. An observed empty artifact inventory is labeled
`GENESIS_OBSERVED_NO_ARTIFACTS`; it cannot prove that no artifacts were
previously deleted. A fully rewritten and rehashed chain cannot be detected
from that chain alone. Archive a trusted terminal hash and the full chain
outside this repository for independent continuity assurance. Receipts are
explicitly `UNSIGNED_HONEST`; GitHub origin checks do not turn them into
cryptographic signatures or proof of production runtime health.

The chain covers runs which reached the witness step. Manual cancellation,
setup failures, and queue overflow beyond GitHub's 100-pending-run limit may
leave runs without receipts. Do not use chain length as proof that every
trigger or source revision was witnessed. See the official
[GitHub concurrency contract](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax).

## SCITT action-receipt profile

`szl_ci_witness.scitt_profile` projects one witness chain record into a JSON
profile of IETF SCITT AI-Agent Action Receipts
([draft-noa-scitt-ai-agent-receipt-01](https://datatracker.ietf.org/doc/draft-noa-scitt-ai-agent-receipt/),
Aug 2026, Standards Track). The CI witness is the acting agent; the recorded
test-step outcome is its action, carried as SCITT-shaped claims (`iss`,
`sub`, `cti`, action type, payload). This is a JSON profile of the draft's
claim roles, not a COSE/CBOR implementation and not a transparency service.

The verifier is deny-first and allowlist-total: every claim, envelope key,
action type and evidence key it accepts is listed in the module, and anything
outside an allowlist fails closed with a `SCITT_HOLD_*` verdict. The payload
digest and the witness chain linkage are both recomputed on verification, so
a tamper-and-rehash attack still fails on the chain. A credential fragment
in any claim is refused, never stripped. Receipts remain
**UNSIGNED_HONEST**; a fabricated signature or tier is rejected rather than
interpreted. `run_conformance()` executes the full negative-conformance case
table (15 mutation classes, every one must fail closed) and seals the result
in a wall-clock-free digest receipt. An accepted envelope means the local
shape, digests and chain linkage recomputed exactly — never trust.

## Doctrine

- Verify predecessors before appending; retain the preceding bytes.
- Failures are recorded, never hidden.
- Timestamps are reported, never backfilled.
- Python 3.11+, standard library only.

## What this is NOT

- Receipts remain UNSIGNED_HONEST; the CI witness is not a release signer.
- Redirect safety does not make an artifact genuine; original run identity, attempt, archive member and terminal hash-chain checks still apply.
- Pull requests and tag dispatches run tests but do not publish trusted branch history.
- The redirect policy does not grant permission to broaden network egress.
- The legacy `record` command accepts caller counts; `record-junit` is the measured CI path, and guessed counts or dashboard colors are not substitutes for the JUnit report.

## License

Apache-2.0 — canonical org text (see LICENSE pointer).

Estate on Hugging Face: models, datasets and Spaces are published under the [SZLHOLDINGS](https://huggingface.co/SZLHOLDINGS) org.
