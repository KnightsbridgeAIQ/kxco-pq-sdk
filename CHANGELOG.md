# Changelog

## 2.4.5 (2026-12-23)

Code quality. No change to the API or its behaviour.

- **ESLint in CI.** ESLint 10 with its recommended rules now runs on every push and pull request, before the tests, across `src`, `test` and the scripts (`npm run lint`). Two rules are relaxed on purpose: names starting with `_` mark values kept unused deliberately, and an empty `catch` marks a failure that is expected and changes nothing. Each finding the first run raised is fixed here.
- **`src/identity.js`.** `Identity.create` no longer initialises `kp` to a `null` that every path overwrote. One test stopped binding a public key it never used.

## 2.4.4 (2026-12-23)

Dependencies. No change to the API or its behaviour.

- **`kxco-post-quantum` floor moves from `^1.15.0` to `^1.16.2`.** 1.16.1 refuses to sign with a `pqKid` that is not its key's fingerprint, and 1.16.2 takes `@noble/post-quantum` 0.8.1 through the NIST ACVP gate. With the floor raised, this package can no longer be installed beside an older core.
- **kxco-pq floors move to today's releases:** `kxco-pq-attest` `^2.3.3`, `kxco-pq-audit` `^1.6.3`, `kxco-pq-hsm` `^1.9.4`, `kxco-pq-network` `^1.2.3`. Each carries the same core floor, and audit and hsm take `@noble/hashes` 2.5.1, so the tree holds one copy of each noble package.
- **`fast-check` 4.11.1 to 5.0.1 (development only).** In 5.0, `fc.assert` returns a promise and the default export is gone. `test/property.test.js` now imports the namespace and awaits every assertion; without that, a property that failed would have passed unnoticed. The harness self-test, which requires a false property to fail, now awaits the rejection.
- **CI.** `github/codeql-action/upload-sarif` moves to its current pinned commit.

## 2.4.3 (2026-12-20)

Dependencies. No source file changed and the API is the same.

- `kxco-post-quantum` dependency floor moves from `^1.13.0` to `^1.15.0`, the current release. It pins `@noble/post-quantum` 0.8.0, and its own `verify` functions still return false on a signature of the wrong length.
- `kxco-pq-attest` dependency floor moves from `^2.3.0` to `^2.3.1`.
- `kxco-pq-audit` dependency floor moves from `^1.6.0` to `^1.6.1`.
- `kxco-pq-hsm` dependency floor moves from `^1.9.0` to `^1.9.2`.
- `kxco-pq-network` dependency floor moves from `^1.2.0` to `^1.2.1`.
- Development dependency fast-check 4.11.0 to 4.11.1.

## 2.4.2 (2026-10-29)

Dependencies. No source file changed and the API is the same.

- `kxco-post-quantum` dependency floor moves from `^1.7.8` to `^1.13.0`, the current release.
- `kxco-pq-attest` dependency floor moves from `^2.0.7` to `^2.3.0`.
- `kxco-pq-audit` dependency floor moves from `^1.4.5` to `^1.6.0`.
- `kxco-pq-hsm` dependency floor moves from `^1.8.0` to `^1.9.0`.
- `kxco-pq-network` dependency floor moves from `^1.0.0` to `^1.2.0`.
- Through `kxco-pq-hsm` 1.9, `koffi` arrives as an optional dependency. kxco-pq-hsm uses it only for on-token ML-KEM decapsulation.

## 2.4.1 (2026-10-11)

Documentation only. The README's Security section names ML-KEM-1024 beside ML-KEM-768: since 2.4.0,
`AuditedHsm.keygen` generates ML-KEM-1024 keys through kxco-pq-hsm 1.8.0. No code change.

## 2.4.0 (2026-10-10)

Typings, and the `kxco-pq-hsm` floor. `AuditedHsm.keygen` accepts `'ml-kem-1024'` in its algorithm type.
At runtime the algorithm was already passed straight through to `kxco-pq-hsm`; the dependency now
requires `kxco-pq-hsm` ^1.8.0, the release that generates ML-KEM-1024 keys.

ML-KEM-1024 keys come from `AuditedHsm.keygen` when the caller asks for `'ml-kem-1024'`; the default algorithm
is unchanged.

## 2.3.0 (2026-10-09)

Runtime support. No change to the API or its behaviour.

**Node.js 22.12 or later is required.** `engines.node` moves from `>=20.19`
to `>=22.12`. Node 20 reached end of life on 30 April 2026. 22.12 is the
first Node 22 release that loads ES modules through `require()` without a
flag, the same property the 20.19 floor provided.

**CI tests every change on Node 22, 24 and 26.** It tested Node 20, 22 and 24 before.

**Releases are built on Node 26**, where they were built on Node 24.

## 2.2.0 (2026-10-07)

**ML-DSA-87 is the default.** `KxcoIdentity.create()` with no `alg` now makes
an ML-DSA-87 identity, randomly or through the hsm, which is asked for
`ml-dsa-87`. Its public key is 2592 bytes and its signatures 4627 bytes, and
its credentials and envelopes carry `alg: 'ML-DSA-87'` and are signed over the
v1.1 messages. `AuditedHsm.keygen(label)` with no algorithm makes an
`ml-dsa-87` key and logs it as one.

Passing `alg: 'ML-DSA-65'` to `create`, or `'ml-dsa-65'` to
`AuditedHsm.keygen`, keeps the old behaviour: an ML-DSA-65 key, with
credentials and envelopes in exactly the v1 shape and bytes.

Existing keys are unaffected. The key decides the set, so an identity made from
an ML-DSA-65 keypair signs and verifies as ML-DSA-65, and a record with no
`alg` is still read as ML-DSA-65.

The kxco-pq-hsm floor is raised to 1.5.0, the first release that generates
ML-DSA-87 keys, because an identity made through the hsm now asks for one.

## 2.1.1

Documentation. No source change.

The package description, the opening of the README and the keywords now say
what 2.1.0 already does: an institution issues ML-DSA-87 credentials as well as
ML-DSA-65 ones, and `verifyChain` checks both. The description now fits the
255 characters the npm registry keeps, so it no longer ends mid-sentence.
`ml-dsa-87` joins the keywords.

## 2.1.0
**ML-DSA-87 identities.** `KxcoIdentity.create({ alg: 'ML-DSA-87' })` makes an
ML-DSA-87 identity, randomly or through the hsm, which is asked for
`ml-dsa-87`. A keypair brought in decides its own set, and `identity.alg`
reports it. ML-DSA-65 stays the default.

**The algorithm travels with the signature.** An ML-DSA-87 institution's
credential carries `alg: 'ML-DSA-87'`, and an ML-DSA-87 identity's envelope does
the same, each signed over a v1.1 message (`kxco-credential-v1.1`,
`kxco-identity-attest-v1.1`) whose second line is the algorithm, so it is inside
the signed bytes. ML-DSA-65 credentials and envelopes keep exactly the v1 shape
and bytes, so they still verify under earlier versions; a record with no `alg`
is read as ML-DSA-65, and a test verifies records made by 2.0.5.

**The key decides on verification.** `verify` and `verifyChain` verify under the
set the key belongs to, and refuse a record naming the other set. `verify`
results carry `alg`. A context field may no longer claim to be the signing
algorithm.

`mlDsa87` and `mlKem1024` are re-exported from `kxco-post-quantum`.

## 2.0.5

Credential and envelope text fields must be one line of well-formed text, at
issue, attest and verify. An expiry that does not parse as a date is treated as
expired. authority and metadata may hold only finite numbers, and a null or
absent authority or metadata reads as the empty value it is signed as.

Field types are enforced, and verify and verifyChain return a result rather
than throwing on JSON input. Empty data attests and verifies. The README says
that `context` fields travel unsigned and are never returned.

## 2.0.4

Documentation. No source change.

A NOTICE file names the copyright owner, Knightsbridge Financial Ltd, trading
as KXCO, and ships in the package, so anyone who redistributes it carries the
attribution, as section 4(d) of the Apache License requires.

## 2.0.3

Documentation. No source change.

**The npm page leads with what the package proves.** The first screen now says what
a credential carries, that the whole chain verifies offline, how every HSM
signature reaches the audit log, the evidence underneath it and the migration
dates set by NIST, Executive Order 14412, OMB M-26-15 and the UK NCSC.

A family table maps every KXCO package to the job it does, and a new For
institutions section sets out the operated services and how to reach us. The
evidence documents are unchanged and linked from the page.

## 2.0.2

Documentation. No source change.

**ASSESSMENT.md rewritten.** The previous version led with what the package
does not do and worked back from there, which described the product as a set of
gaps and buried what it actually proves. It now states the capabilities, the
evidence behind them, and where each concern is owned across the stack.

Nothing has been softened away. Facts a buyer needs are still here, stated as
scope rather than deficiency: which package owns what, what a deployment has to
supply, and what a claim is measured against. The change is which way round they
are told.

## 2.0.1

Documentation and a dependency refresh. No source change.

**ASSESSMENT.md.** Where this package's boundary falls, what cryptographic
agility it has beyond what the primitives provide, and what constrains its
lifecycle. It references the `kxco-post-quantum` evidence rather than restating
it, because a second copy of a conformance claim invites the reader to count it
twice.

**`npm run evidence` now exists.** The README already told you to run it and
there was no such script, so the command failed for anyone who followed it.
The bundle records identity, this package's own tests, its SBOM, registry
signature verification, and the `kxco-post-quantum` version actually installed
rather than the range declared.

**`kxco-post-quantum` refreshed to 1.7.2**, from 1.6.0 in the previous
lockfile. Within the existing range, so no declared dependency changed. Tests
pass unchanged.

## 2.0.0

**`KxcoIdentity` exposes `publicKeyHex`.** kxco-pq-chain 2.1 sends the public
key with a write so the chain can bind it to the registry record, and looks
for exactly that property. Without it, handing a `KxcoIdentity` to `KxcoChain`
fails with `PUBLIC_KEY_REQUIRED`, which made "upgrade the package and you are
migrated" untrue for the identity type this SDK recommends. HSM-backed
identities have it too: only the secret stays behind the hardware boundary.

Re-exports the verification modes, and corrects a claim that should not have
been made.

### Added

`networkConfig`, `networkConfigFromEnv`, `applyVerifyMode`, `readAnchor`,
`KeyRegistry`, `FAILURE`, `VERIFY_MODES`, `CHAIN_ID`, `meter` and `usageEvent`
from the new `kxco-pq-network`. Three modes:

- `signature` — the maths. Offline, free, no server in the path.
- `anchored` — plus an Armature L1 anchor carried by the envelope. Still no
  HTTP at verify time.
- `anchored+live` — plus a live key-registry lookup, which is the only thing
  that can tell you a key was revoked an hour ago. Needs a licence, and fails
  closed if the registry cannot be reached.

`verifyAsync`, `generateClassicalKeypair` and `CLASSICAL_ALGORITHMS` from
`kxco-pq-attest` 2.x. `verify` is unchanged and still synchronous.

`seed`, `jws` and `backend` from `kxco-post-quantum` 1.6: RFC 9964 seed-form
keys and AKP JWKs, compact JWS with the RFC 9964 algorithm names, and a report
of which backend is doing the maths.

### Changed

`kxco-pq-attest` moves to 2.x, which makes envelope version 2 the default. The
anchor is now inside the signed message rather than attached after signing.
Version 1 envelopes still verify unchanged.

### Corrected

The README claimed `@noble/post-quantum` was "independently audited by Cure53
in 2024". **It was not.** No Cure53 engagement has ever covered
`@noble/post-quantum`; it is self-audited by its maintainer only. The other
Noble packages were audited separately and at different dates: hashes by
Cure53 in Jan 2022, curves by Trail of Bits, Kudelski and Cure53 across
2023-2024, ciphers by Cure53 in Sep 2024. This SDK has had no third-party
assessment either. Both are now stated plainly, with a pointer to the evidence
that does exist: the ACVP vectors and the interoperability matrix, which a
customer can re-run.

The `quantum-safe` keyword is removed from the manifest.

## 1.1.6

Earlier releases. See git history.
