# LEADERS-STUDY: szl-ci-witness (tranche 7c, 2026-12-01)

Status: PROPOSE-ONLY research card. Study proposal only: not an approved plan, not an implementation; nothing here authorizes any change to this repository. Merge or close is an owner decision. Scope: public-surface study (GitHub + published standards). Detection rule: every technique carries a source + an applicability test; unverifiable claims are marked unverified and not adopted.

## Repository under study (measured 2026-12-01)

szl-ci-witness: CI witness tooling (src, tools, tests; docs contain SOURCE_CENSUS.md). Fresh docs listing 2026-12-01: no study of any name; zero open PRs at qualification.

## Domain leaders (CI observability / verdict receipts / transparency)

L1. OpenTelemetry for LLM/software traces + multi-layer observability. Source: https://arxiv.org/abs/2604.26152 and https://www.getmaxim.ai/articles/opentelemetry-for-llm-observability-traces-and-metrics/ . Absorb candidate: OTel trace IDs for witness runs where applicable; layered evidence schema stays backward-compatible. Test: existing mesh/lanelogs readers unaffected.
L2. IETF Enforcement Attestation Receipts for AI Inference Decisions. Source: https://www.ietf.org/archive/id/draft-chueayen-attestation-receipts-02.html . Absorb candidate: CI verdicts expressed as signed receipts (decisions as receipt-bound entries). Test: verdict semantics unchanged; a BLOCK stays a BLOCK.
L3. Sigstore Rekor transparency. Source: https://github.com/sigstore/rekor . Absorb candidate: witness-run entries later bound to transparency semantics. UNVERIFIED operational fit; watch only.
L4. MLflow 2026 observability pipelines. Source: https://mlflow.org/articles/setting-up-llm-observability-pipelines-in-2026/ . Absorb candidate: pipeline layering pattern reference. Test: reference only, no dependency adds.

## UNAPPROVED absorb candidates (none approved by this card)

A1. Witness-verdict receipt schema sketch. A2. OTel trace-ID crosswalk note. A3. Negative vectors for witness classes (missed run, spoofed status, partial log). A4. Source-census freshness doctrine: census rows dated, never presented as live state.

## Honest gaps

No adversarial audit exists. Admin resistance UNVERIFIED. Benchmarks: none. Energy/carbon: UNAVAILABLE (not measured). This study is UNSIGNED, not an authorization artifact, not Khipu, not a merge approval. Same-day observations can drift; re-verify before any use.

## Doctrine preserves

Fail-closed stays the default. A witness observes; it never authorizes. MEASURED-only claims. Research pilot only; no obligation, no deadline.
