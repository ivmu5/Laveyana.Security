using System.Security.Cryptography;
using Laveyana.Security.Abstractions.Identifiers;
using Laveyana.Security.Maui.NativeKeys;
using NUnit.Framework;

namespace Laveyana.Security.Tests.Maui;

/// <summary>Contract tests for exact native mapping; fake provider is test-only.</summary>
[TestFixture]
public sealed class PinnedNativeSigningKeyTests
{
    [Test]
    public async Task ReopensSameKeyAcrossAdapterInstancesWithoutCreatingIt()
    {
        using FakeNativeService service = new();
        NativeSigningKeyBinding binding = CreateBinding(service);
        PinnedNativeSigningKey first = new(service, binding);
        PinnedNativeSigningKey reopened = new(service, binding);
        NativeSigningKeyInfo info = await reopened.ReopenAsync();
        Assert.That(info.KeyId, Is.EqualTo(service.NativeId));
        Assert.That(binding.Reference.KeyId, Is.Not.EqualTo(info.KeyId));
        byte[] message = "native-test-only"u8.ToArray();
        byte[] signature = await first.SignAsync(message);
        Assert.That(binding.PublicKey.VerifySignature(message, signature), Is.True);
        Assert.That(service.SignCount, Is.EqualTo(1));
    }

    [Test]
    public void MissingOrReplacedKeyDoesNotSignOrCreate()
    {
        using FakeNativeService service = new();
        NativeSigningKeyBinding binding = CreateBinding(service);
        PinnedNativeSigningKey pinned = new(service, binding);
        service.Missing = true;
        Assert.ThrowsAsync<CryptographicException>(async () => await pinned.ReopenAsync());
        Assert.ThrowsAsync<CryptographicException>(async () => await pinned.SignAsync(new byte[] { 1 }));
        service.Missing = false;
        service.ReportReplacement = true;
        Assert.ThrowsAsync<CryptographicException>(async () => await pinned.SignAsync(new byte[] { 1 }));
        Assert.That(service.SignCount, Is.Zero);
    }

    [Test]
    public void RejectsWrongSignatureEvenWhenMetadataMatches()
    {
        using FakeNativeService service = new();
        PinnedNativeSigningKey pinned = new(service, CreateBinding(service));
        service.SignWithReplacement = true;
        Assert.ThrowsAsync<CryptographicException>(async () => await pinned.SignAsync(new byte[] { 1 }));
        Assert.That(service.SignCount, Is.EqualTo(1));
    }

    [Test]
    public void RejectsKeyReplacementObservedAfterSigning()
    {
        using FakeNativeService service = new();
        PinnedNativeSigningKey pinned = new(service, CreateBinding(service));
        service.ReplaceAfterSigning = true;
        Assert.ThrowsAsync<CryptographicException>(async () => await pinned.SignAsync(new byte[] { 1 }));
        Assert.That(service.SignCount, Is.EqualTo(1));
    }

    [Test]
    public void RejectsWrongProviderAndCanceledOrOversizedRequests()
    {
        using FakeNativeService service = new();
        using FakeNativeService other = new();
        NativeSigningKeyBinding binding = CreateBinding(service);
        Assert.Throws<ArgumentException>(() => new PinnedNativeSigningKey(other, binding));
        PinnedNativeSigningKey pinned = new(service, binding);
        using CancellationTokenSource canceled = new();
        canceled.Cancel();
        Assert.ThrowsAsync<OperationCanceledException>(async () => await pinned.SignAsync(new byte[] { 1 }, canceled.Token));
        Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () => await pinned.SignAsync(new byte[1024 * 1024 + 1]));
        Assert.That(service.SignCount, Is.Zero);
    }

    private static NativeSigningKeyBinding CreateBinding(FakeNativeService service) =>
        new(new KeyReference(service.ProviderId, KeyId.New(), new KeyVersion(2)),
            service.NativeId, service.Info.PublicKey);

    private sealed class FakeNativeService : INativeSigningKeyService, IDisposable
    {
        private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private readonly ECDsa _replacement = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        public ProviderId ProviderId { get; } = ProviderId.New();
        internal KeyId NativeId { get; } = KeyId.New();
        internal bool Missing { get; set; }
        internal bool ReportReplacement { get; set; }
        internal bool SignWithReplacement { get; set; }
        internal bool ReplaceAfterSigning { get; set; }
        internal int SignCount { get; private set; }

        internal NativeSigningKeyInfo Info => new(ProviderId, NativeId,
            (ReportReplacement ? _replacement : _key).ExportSubjectPublicKeyInfo());

        public ValueTask<NativeSigningKeyInfo> CreateAsync(KeyId keyId, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Pinned access must never create a native key.");

        public ValueTask<NativeSigningKeyInfo?> FindAsync(KeyId keyId, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult<NativeSigningKeyInfo?>(Missing || keyId != NativeId ? null : Info);
        }

        public ValueTask<byte[]> SignAsync(KeyId keyId, ReadOnlyMemory<byte> message,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Assert.That(keyId, Is.EqualTo(NativeId));
            SignCount++;
            byte[] result = (SignWithReplacement ? _replacement : _key).SignData(message.Span,
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            if (ReplaceAfterSigning)
            {
                ReportReplacement = true;
            }

            return ValueTask.FromResult(result);
        }

        public ValueTask DeleteAsync(KeyId keyId, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Pinned access must never delete a native key.");

        public void Dispose()
        {
            _key.Dispose();
            _replacement.Dispose();
        }
    }
}
