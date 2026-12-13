using System.Security.Cryptography;

namespace Laveyana.Security.Abstractions.Capabilities;

/// <summary>Immutable, validated public-only ECDSA NIST P-256 key.</summary>
/// <remarks>Possession of this object establishes neither trust nor possession of the private key.</remarks>
public sealed class P256PublicKey
{
    private const string NistP256Oid = "1.2.840.10045.3.1.7";
    private readonly byte[] _subjectPublicKeyInfo;

    /// <summary>Owns a bounded, canonical DER SubjectPublicKeyInfo snapshot.</summary>
    public P256PublicKey(ReadOnlySpan<byte> subjectPublicKeyInfo)
    {
        if (subjectPublicKeyInfo.IsEmpty || subjectPublicKeyInfo.Length > 512)
        {
            throw new ArgumentException("A bounded public key is required.", nameof(subjectPublicKeyInfo));
        }

        // Capture before validation so caller mutations cannot change the validated bytes.
        byte[] snapshot = subjectPublicKeyInfo.ToArray();
        using ECDsa publicKey = ECDsa.Create();
        publicKey.ImportSubjectPublicKeyInfo(snapshot, out int bytesRead);
        ECParameters parameters = publicKey.ExportParameters(false);
        if (bytesRead != snapshot.Length ||
            publicKey.KeySize != 256 ||
            !string.Equals(parameters.Curve.Oid.Value, NistP256Oid, StringComparison.Ordinal) ||
            !publicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(snapshot))
        {
            throw new CryptographicException("Expected a canonical ECDSA NIST P-256 public key.");
        }

        _subjectPublicKeyInfo = snapshot;
        FingerprintSha256 = Convert.ToHexStringLower(SHA256.HashData(snapshot));
    }

    /// <summary>Gets the SHA-256 digest of canonical DER SPKI as 64 lowercase hexadecimal characters.</summary>
    public string FingerprintSha256 { get; }

    /// <summary>Exports a caller-owned copy of the public SPKI only.</summary>
    public byte[] ExportSubjectPublicKeyInfo() => (byte[])_subjectPublicKeyInfo.Clone();

    /// <summary>Compares canonical public-key bytes, not certificate or process identity.</summary>
    public bool Matches(P256PublicKey? other) =>
        other is not null && _subjectPublicKeyInfo.AsSpan().SequenceEqual(other._subjectPublicKeyInfo);

    /// <summary>Verifies SHA-256 / ECDSA IEEE P1363 (64-byte) signatures over exact caller-supplied bytes.</summary>
    /// <remarks>Callers must define their own protocol domain separation and message-size policy.
    /// This primitive must not be used to replace TLS authentication.</remarks>
    public bool VerifySignature(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (signature.Length != 64)
        {
            return false;
        }

        using ECDsa publicKey = ECDsa.Create();
        publicKey.ImportSubjectPublicKeyInfo(_subjectPublicKeyInfo, out _);
        return publicKey.VerifyData(message, signature, HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }
}
