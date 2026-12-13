using Laveyana.Security.Abstractions.Capabilities;
using Laveyana.Security.Abstractions.Identifiers;

namespace Laveyana.Security.Identity;

/// <summary>One immutable snapshot of an explicitly provisioned installation public-key binding.</summary>
/// <remarks>
/// This is not a trust store, authentication result, or authorization grant. Construction does
/// not establish trust. The trusted caller must load a current authoritative record, verify
/// possession through standard TLS, and re-check revocation and expiry before use.
/// </remarks>
public sealed class InstallationTrustBinding
{
    /// <summary>Creates a binding for one exact key version and half-open validity interval.</summary>
    public InstallationTrustBinding(string componentId, Guid installationId, KeyReference keyReference,
        P256PublicKey publicKey, DateTimeOffset notBefore, DateTimeOffset expiresAt, bool isRevoked)
    {
        ArgumentNullException.ThrowIfNull(componentId);
        ArgumentNullException.ThrowIfNull(publicKey);
        if (!IsComponentId(componentId))
        {
            throw new ArgumentException("Expected a bounded canonical component ID.", nameof(componentId));
        }

        if (installationId == Guid.Empty || !keyReference.IsDefined)
        {
            throw new ArgumentException("Defined installation and exact key identities are required.");
        }

        if (expiresAt <= notBefore)
        {
            throw new ArgumentException("The validity interval must be non-empty.", nameof(expiresAt));
        }

        ComponentId = componentId;
        InstallationId = installationId;
        KeyReference = keyReference;
        PublicKey = publicKey;
        NotBefore = notBefore;
        ExpiresAt = expiresAt;
        IsRevoked = isRevoked;
    }

    /// <summary>Gets the canonical component wire ID, not a process identity proof.</summary>
    public string ComponentId { get; }

    /// <summary>Gets the persistent random installation identifier.</summary>
    public Guid InstallationId { get; }

    /// <summary>Gets the exact provider, key and version.</summary>
    public KeyReference KeyReference { get; }

    /// <summary>Gets the pinned canonical public key.</summary>
    public P256PublicKey PublicKey { get; }

    /// <summary>Gets the inclusive validity start.</summary>
    public DateTimeOffset NotBefore { get; }

    /// <summary>Gets the exclusive validity end.</summary>
    public DateTimeOffset ExpiresAt { get; }

    /// <summary>Gets revocation status at the time this snapshot was loaded.</summary>
    public bool IsRevoked { get; }

    /// <summary>Checks only whether supplied values match this non-revoked, currently valid snapshot.</summary>
    /// <remarks>False is a rejection. True is not authentication; stale snapshots cannot enforce
    /// revocation. A trusted clock and a current authoritative record are required.</remarks>
    public bool MatchesPin(string? componentId, Guid installationId, KeyReference keyReference,
        P256PublicKey? publicKey, DateTimeOffset now) =>
        !IsRevoked && now >= NotBefore && now < ExpiresAt &&
        string.Equals(ComponentId, componentId, StringComparison.Ordinal) &&
        InstallationId == installationId && KeyReference == keyReference && PublicKey.Matches(publicKey);

    private static bool IsComponentId(string value)
    {
        if (value.Length is < 1 or > 128 || value[0] == '.' || value[^1] == '.')
        {
            return false;
        }

        bool previousDot = false;
        foreach (char character in value)
        {
            if (character == '.')
            {
                if (previousDot)
                {
                    return false;
                }

                previousDot = true;
            }
            else
            {
                if (character is not (>= 'a' and <= 'z') and not (>= '0' and <= '9'))
                {
                    return false;
                }

                previousDot = false;
            }
        }

        return true;
    }
}
