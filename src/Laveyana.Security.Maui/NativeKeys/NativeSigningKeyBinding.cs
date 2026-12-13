using Laveyana.Security.Abstractions.Capabilities;
using Laveyana.Security.Abstractions.Identifiers;

namespace Laveyana.Security.Maui.NativeKeys;

/// <summary>Immutable mapping from a logical exact key version to a distinct native key ID and pinned public key.</summary>
/// <remarks>
/// This is metadata, not proof of trust, current version, or hardware attestation.
/// An authoritative provisioning store must allocate native IDs uniquely and never reuse them,
/// and protect this mapping against replacement and rollback. No version is inferred from a native ID.
/// </remarks>
public sealed class NativeSigningKeyBinding
{
    /// <summary>Creates a mapping using an independently provisioned public key.</summary>
    public NativeSigningKeyBinding(KeyReference reference, KeyId nativeKeyId, P256PublicKey publicKey)
    {
        if (!reference.IsDefined || !nativeKeyId.IsDefined)
        {
            throw new ArgumentException("Defined logical reference and native key ID are required.");
        }

        Reference = reference;
        NativeKeyId = nativeKeyId;
        PublicKey = publicKey ?? throw new ArgumentNullException(nameof(publicKey));
    }

    /// <summary>Gets the logical exact version, including its owning provider.</summary>
    public KeyReference Reference { get; }

    /// <summary>Gets the distinct ID of the actual provider-owned native key.</summary>
    public KeyId NativeKeyId { get; }

    /// <summary>Gets the independently pinned public key.</summary>
    public P256PublicKey PublicKey { get; }

    /// <summary>Checks exact provider, native ID and public material; does not establish trust.</summary>
    public bool Matches(NativeSigningKeyInfo? info) =>
        info is not null && info.ProviderId == Reference.ProviderId &&
        info.KeyId == NativeKeyId && PublicKey.Matches(info.PublicKey);
}
