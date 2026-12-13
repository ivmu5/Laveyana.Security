using Laveyana.Security.Abstractions.Capabilities;
using Laveyana.Security.Abstractions.Identifiers;

namespace Laveyana.Security.Maui.NativeKeys;

/// <summary>Public information for a device-bound ECDSA NIST P-256 signing key.</summary>
public sealed class NativeSigningKeyInfo
{
    /// <summary>Validates and owns a canonical NIST P-256 public SubjectPublicKeyInfo.</summary>
    public NativeSigningKeyInfo(ProviderId providerId, KeyId keyId, ReadOnlySpan<byte> subjectPublicKeyInfo)
    {
        if (!providerId.IsDefined || !keyId.IsDefined || subjectPublicKeyInfo.IsEmpty || subjectPublicKeyInfo.Length > 512)
        {
            throw new ArgumentException("Defined provider/key identities and a bounded public key are required.");
        }

        PublicKey = new P256PublicKey(subjectPublicKeyInfo);
        ProviderId = providerId;
        KeyId = keyId;
    }

    /// <summary>Stable owning provider identity, not a runtime alias.</summary>
    public ProviderId ProviderId { get; }

    /// <summary>Exact application-owned key identity within ProviderId.</summary>
    public KeyId KeyId { get; }

    /// <summary>Gets the immutable public-only key and its SPKI fingerprint.</summary>
    public P256PublicKey PublicKey { get; }

    /// <summary>Exports only the public X.509 SubjectPublicKeyInfo.</summary>
    public byte[] ExportSubjectPublicKeyInfo() => PublicKey.ExportSubjectPublicKeyInfo();
}
