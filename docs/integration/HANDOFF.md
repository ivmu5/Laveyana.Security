# IPC identity foundation — handoff

**Status: partial implementation / NO-GO for production trusted IPC.** Base master: `a72e3c132df92d081bb92ea88c2ba4d428ae329d`. Code commit: `00c6af3aaf8bf3f482fc6fdb66fdf0693bb30ce0`. Project version stays `1.2610.0-alpha.3`; no release, no package publication, no master merge. Latest GitHub pre-release at inspection: `v1.2610.0-alpha.3`.

## R01–R06 evidence and limits

| Area | State |
| --- | --- |
| R01: inventory | Source inspection of existing key/identity contracts, native signer, assembly boundaries and current audit documentation; not a complete independent audit. |
| R02: hardening | Fixed validation-before-copy in native public key information by validating the owned SPKI snapshot. No demonstrated persistent storage defect closure; SA-03/04/08 remain OPEN. |
| R03: identity | New public-only P-256 representation, SPKI fingerprint and verification; existing native provider APIs remain. Installation key persistence, atomic creation, rotation and reset are not implemented by this patch. |
| R04: trust | Immutable binding and exact pin predicate; no authoritative persistence, provisioning UI, durable revocation, clock policy or rollback-safe trust root. |
| R05: IPC | BLOCKED: no SslStream credential provider, certificate role validation or mTLS with native non-exportable keys demonstrated. |
| R06: tests | Added NUnit test cases for malformed input, immutable snapshot, signatures, key/identity mismatch, time and revocation. Not executed locally: .NET SDK unavailable; GitHub PR CI required. No real two-process or hardware run. |

## API and mapping

- `Laveyana.Security.Abstractions.Capabilities.P256PublicKey(ReadOnlySpan<byte> subjectPublicKeyInfo)` accepts canonical DER P-256 SPKI (1–512 bytes, complete input). `FingerprintSha256` is SHA-256 over exact DER, 64 lowercase hex characters; `ExportSubjectPublicKeyInfo()` returns a copy. `Matches(P256PublicKey?)` compares exact bytes. `VerifySignature(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)` verifies ECDSA SHA-256 IEEE P1363 (64 bytes); wrong-length signatures return false. It is not peer authentication or a handshake.
- `NativeSigningKeyInfo.PublicKey` exposes the same immutable object. Existing constructor, ProviderId, KeyId and SPKI export are preserved. Native signing service remains unversioned; it does not automatically implement the exact versioned executor.
- `Laveyana.Security.Identity.InstallationTrustBinding(string componentId, Guid installationId, KeyReference keyReference, P256PublicKey publicKey, DateTimeOffset notBefore, DateTimeOffset expiresAt, bool isRevoked)`. `MatchesPin(string?, Guid, KeyReference, P256PublicKey?, DateTimeOffset)` checks exact identity/key, inclusive start/exclusive expiry, and snapshot revocation. It consumes no TLS stream and issues no verified identity or authorization grant.
- Component string validation is provisional: ASCII lowercase letters/digits, dot-separated nonempty segments, 1–128 characters; align with Registry's canonical parser at integration. Installation GUID is distinct from process-instance GUID; no process-instance identifier is added here. KeyReference is existing ProviderId / KeyId / positive long KeyVersion (use canonical ToString/Parse); never infer a version from a native KeyId. No new dependencies or wire protocol.

## Integration and threat model

Treat a binding as untrusted data until a trusted local provisioning action establishes it. A match is necessary, never sufficient for authenticating a remote process. The future IPC adapter must use standard TLS mutual authentication, verified certificate roles and expected identity; map the TLS-proven key to the current authoritative record. Reject unknown, expired, revoked or ambiguous bindings and unavailable trust state. A stale snapshot must never authorize a connection or request; rotation and revocation require authoritative state and invalidation of active sessions. No silent TOFU, plaintext fallback, export of private material or reuse of publisher keys.

Same-user malware may be able to access a user's named native key; non-exportability alone does not ensure per-application isolation. Test OS permissions and the actual signer boundary. TPM, Android Keystore and Apple Secure Enclave acceptance remains unverified on hardware; native signer can sign data but that alone does not provide an X509Certificate2 private-key handle compatible with SslStream. No claim of production trust or cross-process support.

IPC may independently test with disposable test credentials in isolated test code. It must not depend on these APIs for production until a secure persistent executor, authoritative trust store/provisioning, TLS adapter, revocation/session invalidation and real two-process Windows acceptance are reviewed. Keep filesystem experimental writes disabled for production. SA-03/SA-04/SA-08 and Phase 27 NO-GO unchanged.

## Verification to run

Run repository structural checks, locked restore, Release build and all NUnit tests on Windows/Linux, and native compilation where required by existing CI. Real TPM/Android/Apple acceptance and real separate-process TLS tests must be reported separately. See [known limitations](../audit/Laveyana.Security.KnownLimitations.md) and [native signing device acceptance](../maui/NativeSigningDeviceAcceptance.md).
