# IPC identity foundation — handoff

**Status: partial implementation / NO-GO for production trusted IPC.** Base master: `a72e3c132df92d081bb92ea88c2ba4d428ae329d`. Initial identity code commit: `00c6af3aaf8bf3f482fc6fdb66fdf0693bb30ce0`; trust lifecycle commit: `fcf39313ce70848697f51851db40c2c5df7655b8`; clock hardening: `671c69f1c7bda227c658053447577f221d097e31`; experimental TLS code: `f83d441ecd8c8bc2ce756de0661af92994309553`. Separate-process test commit: `973bbac307842aced217c8ba9e1d4a4c6d984840`; TPM policy hardening included with this handoff. Exact native key mapping commit: `1009eb94e84f5ac50a4013d3120cbaf54bf2d9a7`. Native provisioning workflow commit: `fdb1762d96357658b7657f078dfbf0dff87b3056`. Pilot activation commit: `fe567f7f27cca382f115f041f57460b97f029f8b`. Project version stays `1.2610.0-alpha.3`; no release, no package publication, no master merge. Latest GitHub pre-release at inspection: `v1.2610.0-alpha.3`.

## R01–R06 evidence and limits

| Area | State |
| --- | --- |
| R01: inventory | Source inspection of existing key/identity contracts, native signer, assembly boundaries and current audit documentation; not a complete independent audit. |
| R02: hardening | Fixed validation-before-copy in native public key information by validating the owned SPKI snapshot. Added strict Windows TPM key policy verification on create/open (provider, name, algorithm, user scope, persistence, no export, signing-only) and extended opt-in device test. No demonstrated persistent storage defect closure; SA-03/04/08 remain OPEN. |
| R03: identity | New public-only P-256 representation, SPKI fingerprint and verification; existing native provider APIs remain. Explicit logical-version to native-ID mapping and pinned reopening/signing implemented; one-shot creation/recovery journal contract implemented; pilot activation and compare-and-swap rotation are wired; authoritative journal persistence, durable activation/rotation, atomic native/storage transaction and reset remain open. |
| R04: trust | Immutable binding, exact pin predicate and explicit bounded volatile trust lifecycle (registration, rotation, revocation, current-pin lookup, observed clock regression rejection). No authoritative persistence, provisioning UI, durable revocation or rollback-safe trust root. |
| R05: IPC | Experimental SslStream options and certificate role/pin validation implemented; same-process duplex pipe test and independent-process pipe integration test added; latest execution pending. Production blocked: no accepted persistent/native TLS credential provider or authoritative trust source. |
| R06: tests | Added NUnit test cases for malformed input, immutable snapshot, signatures, key/identity mismatch, time, explicit enrollment, duplicate/reused keys, revocation, competing rotations and backward clock steps. Not executed locally: .NET SDK unavailable; GitHub PR CI required. Added disposable mTLS over a local pipe, role/pin and platform error rejection tests. Two-process test added; execution results pending. No physical hardware run. |

## API and mapping

- `Laveyana.Security.Abstractions.Capabilities.P256PublicKey(ReadOnlySpan<byte> subjectPublicKeyInfo)` accepts canonical DER P-256 SPKI (1–512 bytes, complete input). `FingerprintSha256` is SHA-256 over exact DER, 64 lowercase hex characters; `ExportSubjectPublicKeyInfo()` returns a copy. `Matches(P256PublicKey?)` compares exact bytes. `VerifySignature(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)` verifies ECDSA SHA-256 IEEE P1363 (64 bytes); wrong-length signatures return false. It is not peer authentication or a handshake.
- `NativeSigningKeyInfo.PublicKey` exposes the same immutable object. Existing constructor, ProviderId, KeyId and SPKI export are preserved. Native signing service remains unversioned; it does not automatically implement the exact versioned executor.
- `Laveyana.Security.Identity.InstallationTrustBinding(string componentId, Guid installationId, KeyReference keyReference, P256PublicKey publicKey, DateTimeOffset notBefore, DateTimeOffset expiresAt, bool isRevoked)`. `MatchesPin(string?, Guid, KeyReference, P256PublicKey?, DateTimeOffset)` checks exact identity/key, inclusive start/exclusive expiry, and snapshot revocation. It consumes no TLS stream and issues no verified identity or authorization grant.
- Component string validation is provisional: ASCII lowercase letters/digits, dot-separated nonempty segments, 1–128 characters; align with Registry's canonical parser at integration. Installation GUID is distinct from process-instance GUID; no process-instance identifier is added here. KeyReference is existing ProviderId / KeyId / positive long KeyVersion (use canonical ToString/Parse); never infer a version from a native KeyId. No new dependencies or wire protocol.

## Volatile trust lifecycle (test/pilot only)

`Laveyana.Security.Identity.VolatileInstallationTrustStore(int maximumKeyHistory = 4096, TimeProvider? clock = null)` starts empty; history bound 1–65536. Public methods:

- `TryRegister(InstallationTrustBinding binding, string confirmedFingerprint)`: explicit trusted-local provisioning only; the independently confirmed lowercase fingerprint must match. Reject revoked, future/expired, previously used installation, exact key reference or fingerprint.
- `TryRotate(KeyReference expectedReference, InstallationTrustBinding replacement, string confirmedFingerprint)`: atomically compares the expected active valid key, requires same installation/component/provider/logical key, strictly increasing version and fresh confirmed public material. No implicit recovery.
- `TryRevoke(string componentId, Guid installationId, KeyReference expectedReference)`: idempotent exact-current revocation even after expiry or budget exhaustion. Retains tombstones and history for the instance lifetime.
- `MatchesCurrentPin(string? componentId, Guid installationId, KeyReference reference, P256PublicKey? publicKey)`: point-in-time current pin lookup. False denies; true is not TLS possession proof or authorization. All methods synchronize on a single instance lock.

The clock is read from the configured TimeProvider; observed backward steps deny checks and registration/rotation until the clock reaches the last observed time. Revocation does not require the clock. This is not a secure time source; history and time watermark disappear on restart. Never automatically reconstruct trust from remote claims. An independently verified local caller is responsible for the confirmation, not the fingerprint comparison itself. There is no DI default, durable provider, session lease, event or invalidation mechanism. Store full is a denial, not eviction. Native unversioned keys now have an explicit pinned mapping helper; authoritative rotation and mapping persistence are still required. No new package dependencies.

## Experimental TLS adapter (test/pilot only)

`Laveyana.Security.Identity.ExperimentalPinnedTlsPeer(VolatileInstallationTrustStore store, InstallationTrustBinding expectedPeer)` fixes an expected component/installation/exact reference and pin.

- `CreateClientOptions(X509Certificate2 localCertificate, string targetHost, X509Certificate2 trustedRoot)` produces SslClientAuthenticationOptions; requires explicit client credential and expected server name.
- `CreateServerOptions(X509Certificate2 localCertificate, X509Certificate2 trustedRoot)` produces SslServerAuthenticationOptions; requires client authentication. The local certificate must have a private-key handle and explicit correct role.
- Both allow TLS 1.2/1.3, disable renegotiation and TLS resumption, use an independently configured CustomRootTrust root, reject platform chain/name/missing-certificate errors and require a current matching pin. Require explicit end-entity basic constraints, digital signature usage, exactly one role EKU (client or server), a currently valid P-256 certificate. No custom handshake or key export.
- `MatchesCurrentServerCertificate(X509Certificate2?)` and `MatchesCurrentClientCertificate(X509Certificate2?)` recheck the actual authenticated certificate's current pin/role/validity. These do not independently verify chain, name or possession and must never be used on certificate data from application payloads as an authentication proof. On false or error, the caller rejects dispatch and closes the session; already executing operations are not automatically canceled.
- Offline test policy explicitly disables certificate downloads and certificate revocation checks. The pin store supplies only process-local pin revocation. This is intentionally not general production PKI policy. The caller owns root provisioning, option/certificate lifetime and transport, must not modify options to weaken checks, and must verify SslStream.IsAuthenticated/IsMutuallyAuthenticated/IsEncrypted before dispatch. No automatic registration, trust-root installation, network listening, or production fallback.

The added test uses disposable locally generated certificates, real SslStream and a duplex named pipe in **one process**. It verifies mutual authentication, data transfer and rejection after pin revocation on recheck. A separate integration test now launches an independent dotnet vstest worker over a CurrentUserOnly named pipe. It verifies distinct process IDs, mutual authentication, data exchange and denial of a subsequent request after revocation. Test-only client PFX is generated per run and passed in the worker environment; no production credential may use this mechanism. On Windows the import may use a temporary key container; no PersistKeySet is requested. This is not hardware acceptance or proof of cross-user/remote pipe ACL restrictions. Native certificate/handle integration and production trust gates remain open.

## Integration and threat model

Treat a binding as untrusted data until a trusted local provisioning action establishes it. A match is necessary, never sufficient for authenticating a remote process. A production IPC adapter must use standard TLS mutual authentication, verified certificate roles and expected identity; map the TLS-proven key to the current authoritative record. Reject unknown, expired, revoked or ambiguous bindings and unavailable trust state. A stale snapshot must never authorize a connection or request; rotation and revocation require authoritative state and invalidation of active sessions. No silent TOFU, plaintext fallback, export of private material or reuse of publisher keys.

Same-user malware may be able to access a user's named native key; non-exportability alone does not ensure per-application isolation. Test OS permissions and the actual signer boundary. TPM, Android Keystore and Apple Secure Enclave acceptance remains unverified on hardware; native signer can sign data but that alone does not provide an X509Certificate2 private-key handle compatible with SslStream. No claim of production trust or cross-process support.

IPC may independently test with disposable test credentials in isolated test code. It must not depend on these APIs for production until a secure persistent executor, authoritative trust store/provisioning, TLS adapter, revocation/session invalidation and real two-process Windows acceptance are reviewed. Keep filesystem experimental writes disabled for production. SA-03/SA-04/SA-08 and Phase 27 NO-GO unchanged.

## Native exact-version mapping (experimental)

- `Laveyana.Security.Maui.NativeKeys.NativeSigningKeyBinding(KeyReference reference, KeyId nativeKeyId, P256PublicKey publicKey)` records the logical exact version independently of the actual native key ID. The reference's ProviderId must own the native key. `Matches(NativeSigningKeyInfo?)` checks the native provider, ID and complete public material.
- `PinnedNativeSigningKey(INativeSigningKeyService service, NativeSigningKeyBinding binding)` performs no creation or enrollment. `ReopenAsync(CancellationToken)` rejects unavailable or replaced native keys and provider identity changes without fallback.
- `SignAsync(ReadOnlyMemory<byte>, CancellationToken)` snapshots input (maximum 1 MiB), checks the native key before and after signing, independently verifies the signature against the pinned SPKI, and returns a fresh signature. Temporary message/signature buffers are cleared. This is a consistency helper; it cannot prevent an already-started signing operation or enforce durable revocation, and does not implement IVersionedSignatureKeyOperations.
- Each new material version should receive a distinct, never reused native KeyId. The logical KeyReference.KeyId can remain stable during rotation. No native key version is inferred, and no create, delete, automatic recovery, persistence or TLS credential API is provided here. Caller must independently authorize the current exact version and domain-separate signed messages.

Five NUnit contract tests exercise stable reopening, missing/replaced keys, wrong signing output, a key change during signing, wrong provider, cancellation and size limits. They use a test-only provider, not a physical TPM. CI for this change is pending.

### Persistent provisioning requirements

The application or a separately reviewed authoritative provider must reserve the installation GUID, logical KeyReference and fresh native KeyId durably before native creation. After uncertain creation, inspect the exact reserved native ID; an existing key must never be silently adopted if its expected public pin has not been independently established. Commit the verified mapping atomically with the lifecycle transition; on uncertainty, deny new signing until authoritative reconciliation. Rotation must keep the previous version denied once committed and never recycle native IDs. Explicit reset requires a new installation identity and revocation of the previous one. These are integration requirements, not implemented durable guarantees. SA-03 and SA-08 prohibit treating the experimental filesystem as the trust authority.

## Native Windows TPM hardening

The existing WindowsTpmSigningKeyService now checks the actual CNG key on creation and every reopen, including exact expected name, Microsoft Platform Crypto Provider, ECDSA P-256, current-user persisted scope, CngExportPolicies.None and signing-only usage. An unsupported or incompatible key fails closed. A failure during creation can leave a named key requiring reconciliation; no automatic deletion, overwrite or weaker provider fallback is introduced. This is policy verification, not hardware attestation. The opt-in TPM test now also checks stable public fingerprint and attempts a private export of a disposable test key; unexpected exported bytes are zeroed and the test fails. Actual hardware remains unverified.

## CI finding: Windows Schannel

Initial TLS CI run 49102294273 passed Ubuntu, Android/Apple compilation and source/docs, but Windows unit tests failed with AuthenticationException (platform does not support ephemeral keys / SEC_E_NO_CREDENTIALS). The test-only leaf certificate factory now reimports disposable credentials on Windows with DefaultKeySet, without PersistKeySet, and zeros the intermediate PFX bytes. Linux keeps ephemeral credentials. No production API or authentication policy was weakened. Re-run required; hardware-backed certificate compatibility remains unproven.

## CI finding: nullable CNG provider

Run 49102685563 failed Android and Apple compilation at WindowsTpmSigningKeyService.cs:141 (CS8602: CngKey.Provider is nullable). The policy comparison now rejects null provider metadata rather than dereferencing it. No nullable suppression or policy relaxation. The Windows TLS fixture fix remains unverified because native compilation blocked the required build/test jobs in this run.

## Experimental native provisioning journal

`NativeProvisioningRecord` captures operation GUID, installation GUID, exact KeyReference, reserved native KeyId, revision and state. Legal proposed transitions: Reserved (1) -> CreationUncertain (2) -> Confirmed (3); a pending record may instead become Abandoned. Confirmed is not active trust. The public constructor supports rehydration but does not establish historical validity.

`INativeProvisioningJournal` requires durable unique reservation, authoritative reads and atomic exact-record compare-and-swap. Implementations must reject identity changes, illegal transitions and rollback, retain native-ID tombstones and throw on unavailable state. There is deliberately no built-in persistent backend or DI default.

`ExperimentalNativeProvisioning.CreateReservedAsync(operationId, cancellationToken)` claims the reserved record before attempting native creation once. If commit or native creation is uncertain, no automatic retry is allowed. `InspectUncertainAsync` reads only the reserved native ID and may return null. `ConfirmAsync(operationId, confirmedFingerprint, cancellationToken)` independently reopens that ID and records the exact confirmed public binding through CAS. The trusted local caller must verify the fingerprint independently; the helper does not establish user consent or possession. Abandonment is a proposed journal transition, not native deletion or cancellation. A concurrent in-flight native operation may leave an orphan; administrative reconciliation must preserve the tombstone. No durable activation, transaction across stores, production key custody or rollback guarantee is claimed.

Contract tests exercise one-shot creation, uncertain recovery, confirmation mismatch, CAS conflict, wrong provider and terminal state transitions with test-only memory doubles. These do not qualify a persistent journal. CI pending.

## CI finding: Windows pipe write timeout

Run 49102928412 passed Ubuntu, Android and Apple compilation, and source/docs. Windows unit tests reached the TLS data exchange but failed with OperationCanceledException in PipeStream write after 30 seconds; 389 passed, 1 skipped, 1 failed. The same-process test now starts reading and writing concurrently instead of awaiting the write before reading. This targets pipe backpressure; verification is pending. No TLS policy or test assertion was removed.

## Explicit pilot activation bridge

`Laveyana.Security.Abstractions.Providers.IExperimentalInstallationTrustActivation` provides a narrow synchronous atomic pin transition port (component ID, installation GUID, exact reference, public key, validity, independently confirmed fingerprint, optional expected reference). `VolatileInstallationTrustStore.TryActivate` implements it: missing expected reference registers only a new installation; otherwise the exact current reference must match for rotation. A logical provider/key pair is now reserved to one installation for the instance lifetime, even across versions; cross-installation reuse is rejected.

`ExperimentalNativeProvisioning.TryActivateConfirmedAsync` reads the terminal Confirmed journal record, checks the explicitly supplied fingerprint, reopens the exact native key and invokes the port. No automatic trust activation occurs during creation or confirmation. No new assembly dependency, default registration, remote identity grant, or production backend. The component ID and validity come from a trusted local authority; the current journal schema does not record component assignment. The helper is not an atomic transaction across native storage, journal and trust store, cannot prevent a later native key change, and must not be used as proof of peer authentication. A new process loses volatile trust and its history; production remains blocked.

Two additional NUnit tests cover pending/confirmed activation, wrong fingerprint, missing native key, revoke/replay, stale rotation, and cross-installation logical key reuse. Test-only journal and signer; no hardware acceptance.

## CI finding: separate-process Windows fixture export

Run 49103347827 passed source/docs, Android/Apple compilation, Ubuntu and Windows unit tests. Windows integration failed only at StartWorker exporting the disposable client PFX: "Key not valid for use in specified state" (140 passed, 29 skipped, 1 failed). The client is not used as a TLS credential in the parent, so its original generated fixture is now transferred once before Windows temporary key-container import. Only the server is reimported in the parent; the worker imports its client fixture without Exportable or PersistKeySet. No native key export policy or production behavior is changed. Verification pending.

## Verification to run

Run repository structural checks, locked restore, Release build and all NUnit tests on Windows/Linux, and native compilation where required by existing CI. Real TPM/Android/Apple acceptance and real separate-process TLS tests must be reported separately. See [known limitations](../audit/Laveyana.Security.KnownLimitations.md) and [native signing device acceptance](../maui/NativeSigningDeviceAcceptance.md).
