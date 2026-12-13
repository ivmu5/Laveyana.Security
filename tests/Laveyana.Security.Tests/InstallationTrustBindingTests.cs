using System.Security.Cryptography;
using Laveyana.Security.Abstractions.Capabilities;
using Laveyana.Security.Abstractions.Identifiers;
using Laveyana.Security.Identity;
using NUnit.Framework;

namespace Laveyana.Security.Tests;

/// <summary>Public-key and binding checks with disposable in-memory keys only.</summary>
[TestFixture]
public sealed class InstallationTrustBindingTests
{
    /// <summary>Validates immutable SPKI, stable digest and signature format.</summary>
    [Test]
    public void PublicKeyOwnsCanonicalSnapshotAndVerifiesSignature()
    {
        using ECDsa signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = signer.ExportSubjectPublicKeyInfo();
        byte[] original = (byte[])spki.Clone();
        P256PublicKey publicKey = new(spki);
        spki[0] ^= 1;
        byte[] exported = publicKey.ExportSubjectPublicKeyInfo();
        exported[0] ^= 1;
        byte[] message = "test-only"u8.ToArray();
        byte[] signature = signer.SignData(message, HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        Assert.That(publicKey.ExportSubjectPublicKeyInfo(), Is.EqualTo(original));
        Assert.That(publicKey.FingerprintSha256, Is.EqualTo(Convert.ToHexStringLower(SHA256.HashData(original))));
        Assert.That(publicKey.Matches(new P256PublicKey(original)), Is.True);
        Assert.That(publicKey.VerifySignature(message, signature), Is.True);
        Assert.That(publicKey.VerifySignature("changed"u8, signature), Is.False);
        Assert.That(publicKey.VerifySignature(message, signature.AsSpan(1)), Is.False);
        Assert.That(new P256PublicKey(other.ExportSubjectPublicKeyInfo()).VerifySignature(message, signature), Is.False);
    }

    /// <summary>Rejects trailing bytes and unsupported curves.</summary>
    [Test]
    public void RejectsNonCanonicalAndUnsupportedPublicKeys()
    {
        using ECDsa signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa other = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        byte[] spki = signer.ExportSubjectPublicKeyInfo();
        byte[] trailing = [.. spki, 0];
        Assert.Throws<CryptographicException>(() => new P256PublicKey(trailing));
        Assert.Throws<CryptographicException>(() => new P256PublicKey(other.ExportSubjectPublicKeyInfo()));
        Assert.Throws<ArgumentException>(() => new P256PublicKey(new byte[513]));
    }

    /// <summary>Rejects mismatch, stale version, revoked binding and out-of-window time.</summary>
    [Test]
    public void PinMatchingRequiresAllFieldsAndValidTime()
    {
        using ECDsa signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        P256PublicKey key = new(signer.ExportSubjectPublicKeyInfo());
        P256PublicKey wrongKey = new(other.ExportSubjectPublicKeyInfo());
        Guid installation = Guid.NewGuid();
        KeyReference reference = new(ProviderId.New(), KeyId.New(), new KeyVersion(2));
        KeyReference old = new(reference.ProviderId, reference.KeyId, new KeyVersion(1));
        DateTimeOffset start = DateTimeOffset.UnixEpoch;
        DateTimeOffset end = start.AddDays(1);
        const string component = "com.laveyana.lavpulse";
        InstallationTrustBinding binding = new(component, installation, reference, key, start, end, false);
        InstallationTrustBinding revoked = new(component, installation, reference, key, start, end, true);
        Assert.That(binding.MatchesPin(component, installation, reference, key, start), Is.True);
        Assert.That(binding.MatchesPin(component, installation, reference, key, end), Is.False);
        Assert.That(binding.MatchesPin(component, installation, reference, key, start.AddTicks(-1)), Is.False);
        Assert.That(binding.MatchesPin(component, installation, old, key, start), Is.False);
        Assert.That(binding.MatchesPin(component, installation, reference, wrongKey, start), Is.False);
        Assert.That(binding.MatchesPin(component, installation, reference, null, start), Is.False);
        Assert.That(binding.MatchesPin(component, Guid.NewGuid(), reference, key, start), Is.False);
        Assert.That(binding.MatchesPin("com.laveyana.lavosc", installation, reference, key, start), Is.False);
        Assert.That(revoked.MatchesPin(component, installation, reference, key, start), Is.False);
    }

    /// <summary>Rejects undefined identity and invalid component grammar or intervals.</summary>
    [Test]
    public void BindingRejectsInvalidInputs()
    {
        using ECDsa signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        P256PublicKey key = new(signer.ExportSubjectPublicKeyInfo());
        Guid installation = Guid.NewGuid();
        KeyReference reference = new(ProviderId.New(), KeyId.New(), new KeyVersion(1));
        DateTimeOffset start = DateTimeOffset.UnixEpoch;
        DateTimeOffset end = start.AddDays(1);
        Assert.Throws<ArgumentException>(() => new InstallationTrustBinding("COM.laveyana", installation, reference, key, start, end, false));
        Assert.Throws<ArgumentException>(() => new InstallationTrustBinding("com..laveyana", installation, reference, key, start, end, false));
        Assert.Throws<ArgumentException>(() => new InstallationTrustBinding("com.laveyana", Guid.Empty, reference, key, start, end, false));
        Assert.Throws<ArgumentException>(() => new InstallationTrustBinding("com.laveyana", installation, default, key, start, end, false));
        Assert.Throws<ArgumentException>(() => new InstallationTrustBinding("com.laveyana", installation, reference, key, start, start, false));
    }
}
