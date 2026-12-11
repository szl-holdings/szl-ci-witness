# Passport composition (propose-only)

An unsigned, read-only passport records scope and explicit non-claims. A
PASS is a local shape/digest/scope consistency result, not a signature,
subject-byte attestation, or authorization for deployment, model quality,
training, or any other production action. Subject availability is a
caller-supplied observation, not independently established here.

Composition requires the same canonical subject SHA-256 and current,
overlapping validity windows; it intersects scope and unions non-claims.
Malformed or tampered data fails closed; unavailable, expired or mismatched
subjects and disjoint scopes are held. No network or production integration
is included. Parent proposal remains owner-gated.
