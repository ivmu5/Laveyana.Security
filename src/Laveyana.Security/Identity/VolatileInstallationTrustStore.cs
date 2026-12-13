using Laveyana.Security.Abstractions.Capabilities;
using Laveyana.Security.Abstractions.Identifiers;
using Laveyana.Security.Abstractions.Providers;

namespace Laveyana.Security.Identity;

/// <summary>Bounded, process-local installation pin lifecycle for controlled evaluation only.</summary>
/// <remarks>
/// Not durable, rollback protected, or a peer authentication mechanism. Instantiate explicitly
/// in test or pilot composition; never restore production trust by automatically registering
/// peers after restart. Only a trusted local provisioning authority may call mutation methods.
/// A fingerprint comparison checks the caller's confirmation, not the authority of the caller.
/// Recheck current pins on each use; a match does not establish possession or revoke a TLS session.
/// </remarks>
public sealed class VolatileInstallationTrustStore : IExperimentalInstallationTrustActivation
{
    private readonly object _sync = new();
    private readonly Dictionary<Guid, InstallationTrustBinding> _bindings = [];
    private readonly HashSet<KeyReference> _usedReferences = [];
    private readonly HashSet<(ProviderId, KeyId)> _usedLogicalKeys = [];
    private readonly HashSet<string> _usedFingerprints = new(StringComparer.Ordinal);
    private readonly TimeProvider _clock;
    private readonly int _maximumKeyHistory;
    private DateTimeOffset _latestObservedTime = DateTimeOffset.MinValue;

    /// <summary>Creates an initially empty store with a bounded lifetime key history.</summary>
    /// <param name="maximumKeyHistory">Maximum number of distinct keys accepted, including retired and revoked keys.</param>
    /// <param name="clock">Trusted local clock; defaults to the system clock.</param>
    public VolatileInstallationTrustStore(int maximumKeyHistory = 4096, TimeProvider? clock = null)
    {
        if (maximumKeyHistory is < 1 or > 65536)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumKeyHistory));
        }

        _maximumKeyHistory = maximumKeyHistory;
        _clock = clock ?? TimeProvider.System;
    }

    /// <summary>Registers a new installation only with an explicitly confirmed canonical fingerprint.</summary>
    /// <remarks>The trusted caller must independently verify the fingerprint with the user or provisioning authority.
    /// No implicit trust, replacement, re-registration or future-dated enrollment is performed.</remarks>
    public bool TryRegister(InstallationTrustBinding binding, string confirmedFingerprint)
    {
        ArgumentNullException.ThrowIfNull(binding);
        lock (_sync)
        {
            if (!TryReadClock(out DateTimeOffset now) ||
                _bindings.ContainsKey(binding.InstallationId) ||
                _usedLogicalKeys.Contains((binding.KeyReference.ProviderId, binding.KeyReference.KeyId)) ||
                !CanAccept(binding, confirmedFingerprint, now))
            {
                return false;
            }

            Remember(binding);
            _usedLogicalKeys.Add((binding.KeyReference.ProviderId, binding.KeyReference.KeyId));
            _bindings.Add(binding.InstallationId, binding);
            return true;
        }
    }

    /// <summary>Atomically replaces a currently valid pin using an exact expected reference and a new confirmed pin.</summary>
    /// <remarks>Only the same component, installation, provider and logical key with a strictly higher
    /// version and never-used public key may rotate. Revoked or expired installations require new
    /// explicit provisioning under a new installation ID; no recovery or reset is implicit.</remarks>
    public bool TryRotate(KeyReference expectedReference, InstallationTrustBinding replacement,
        string confirmedFingerprint)
    {
        ArgumentNullException.ThrowIfNull(replacement);
        lock (_sync)
        {
            if (!TryReadClock(out DateTimeOffset now) ||
                !_bindings.TryGetValue(replacement.InstallationId, out InstallationTrustBinding? current) ||
                current.KeyReference != expectedReference ||
                !current.MatchesPin(replacement.ComponentId, replacement.InstallationId,
                    expectedReference, current.PublicKey, now) ||
                replacement.KeyReference.ProviderId != current.KeyReference.ProviderId ||
                replacement.KeyReference.KeyId != current.KeyReference.KeyId ||
                replacement.KeyReference.Version.Value <= current.KeyReference.Version.Value ||
                !CanAccept(replacement, confirmedFingerprint, now))
            {
                return false;
            }

            Remember(replacement);
            _bindings[replacement.InstallationId] = replacement;
            return true;
        }
    }

    /// <inheritdoc />
    public bool TryActivate(string componentId, Guid installationId, KeyReference reference,
        P256PublicKey publicKey, DateTimeOffset notBefore, DateTimeOffset expiresAt,
        string confirmedFingerprint, KeyReference? expectedReference = null)
    {
        InstallationTrustBinding binding = new(componentId, installationId, reference, publicKey,
            notBefore, expiresAt, false);
        return expectedReference is KeyReference expected
            ? TryRotate(expected, binding, confirmedFingerprint)
            : TryRegister(binding, confirmedFingerprint);
    }

    /// <summary>Revokes the exact current binding, retaining its identity and history for this store's lifetime.</summary>
    /// <remarks>A stale reference cannot revoke a replacement key. Revocation is idempotent for the
    /// current reference, and is permitted even after expiry or exhaustion of the history budget.</remarks>
    public bool TryRevoke(string componentId, Guid installationId, KeyReference expectedReference)
    {
        lock (_sync)
        {
            if (!_bindings.TryGetValue(installationId, out InstallationTrustBinding? current) ||
                !string.Equals(current.ComponentId, componentId, StringComparison.Ordinal) ||
                current.KeyReference != expectedReference)
            {
                return false;
            }

            if (!current.IsRevoked)
            {
                _bindings[installationId] = new InstallationTrustBinding(current.ComponentId,
                    current.InstallationId, current.KeyReference, current.PublicKey,
                    current.NotBefore, current.ExpiresAt, true);
            }

            return true;
        }
    }

    /// <summary>Checks the latest pin under the store lock using the store's clock.</summary>
    /// <remarks>Returns false for unknown, revoked, expired or mismatched identities.
    /// A true result is a point-in-time pin match only, not a session lease or authentication proof.
    /// Observed backward clock steps return false until time catches up. Clock errors propagate
    /// and must be treated as denial by the caller.</remarks>
    public bool MatchesCurrentPin(string? componentId, Guid installationId, KeyReference reference,
        P256PublicKey? publicKey)
    {
        lock (_sync)
        {
            return TryReadClock(out DateTimeOffset now) &&
                _bindings.TryGetValue(installationId, out InstallationTrustBinding? binding) &&
                binding.MatchesPin(componentId, installationId, reference, publicKey, now);
        }
    }

    // Reject observed backward clock steps within this process. This is not a trusted
    // persistent time authority and cannot detect changes before the first observation.
    private bool TryReadClock(out DateTimeOffset now)
    {
        now = _clock.GetUtcNow();
        if (now < _latestObservedTime)
        {
            return false;
        }

        _latestObservedTime = now;
        return true;
    }

    private bool CanAccept(InstallationTrustBinding binding, string confirmedFingerprint, DateTimeOffset now) =>
        _usedReferences.Count < _maximumKeyHistory &&
        !_usedReferences.Contains(binding.KeyReference) &&
        !_usedFingerprints.Contains(binding.PublicKey.FingerprintSha256) &&
        string.Equals(binding.PublicKey.FingerprintSha256, confirmedFingerprint, StringComparison.Ordinal) &&
        binding.MatchesPin(binding.ComponentId, binding.InstallationId, binding.KeyReference, binding.PublicKey, now);

    private void Remember(InstallationTrustBinding binding)
    {
        _usedReferences.Add(binding.KeyReference);
        _usedFingerprints.Add(binding.PublicKey.FingerprintSha256);
    }
}
