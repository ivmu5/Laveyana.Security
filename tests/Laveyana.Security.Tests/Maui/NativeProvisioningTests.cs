using System.Security.Cryptography;
using Laveyana.Security.Abstractions.Identifiers;
using Laveyana.Security.Maui.NativeKeys;
using NUnit.Framework;

namespace Laveyana.Security.Tests.Maui;

[TestFixture]
public sealed class NativeProvisioningTests
{
    [Test]
    public async Task CreationIsClaimedBeforeNativeCallAndCannotBeRetried()
    {
        using TestService service = new();
        NativeProvisioningRecord reserved = Reserve(service);
        TestJournal journal = new(reserved);
        ExperimentalNativeProvisioning provisioning = new(service, journal);
        service.OnCreate = () => Assert.That(journal.Current.State, Is.EqualTo(NativeProvisioningState.CreationUncertain));
        NativeSigningKeyInfo info = await provisioning.CreateReservedAsync(reserved.OperationId);
        Assert.That(service.CreateCount, Is.EqualTo(1));
        Assert.ThrowsAsync<InvalidOperationException>(async () => await provisioning.CreateReservedAsync(reserved.OperationId));
        NativeProvisioningRecord confirmed = await provisioning.ConfirmAsync(reserved.OperationId, info.PublicKey.FingerprintSha256);
        Assert.That(confirmed.State, Is.EqualTo(NativeProvisioningState.Confirmed));
        Assert.That(confirmed.Binding!.Matches(info), Is.True);
        Assert.That(confirmed.Revision, Is.EqualTo(3));
        Assert.That(service.CreateCount, Is.EqualTo(1));
    }

    [Test]
    public async Task UncertainCreationRequiresInspectionAndIndependentConfirmation()
    {
        using TestService service = new() { ThrowAfterCreate = true };
        NativeProvisioningRecord reserved = Reserve(service);
        TestJournal journal = new(reserved);
        ExperimentalNativeProvisioning provisioning = new(service, journal);
        Assert.ThrowsAsync<IOException>(async () => await provisioning.CreateReservedAsync(reserved.OperationId));
        Assert.That(journal.Current.State, Is.EqualTo(NativeProvisioningState.CreationUncertain));
        Assert.ThrowsAsync<InvalidOperationException>(async () => await provisioning.CreateReservedAsync(reserved.OperationId));
        NativeSigningKeyInfo? found = await provisioning.InspectUncertainAsync(reserved.OperationId);
        Assert.That(found, Is.Not.Null);
        Assert.ThrowsAsync<InvalidOperationException>(async () => await provisioning.ConfirmAsync(reserved.OperationId, "wrong"));
        Assert.That(journal.Current.State, Is.EqualTo(NativeProvisioningState.CreationUncertain));
        Assert.That((await provisioning.ConfirmAsync(reserved.OperationId, found!.PublicKey.FingerprintSha256)).State,
            Is.EqualTo(NativeProvisioningState.Confirmed));
        Assert.That(service.CreateCount, Is.EqualTo(1));
    }

    [Test]
    public void FailedClaimAndWrongProviderDoNotCreate()
    {
        using TestService service = new();
        using TestService other = new();
        NativeProvisioningRecord reserved = Reserve(service);
        TestJournal journal = new(reserved) { RejectAdvance = true };
        ExperimentalNativeProvisioning provisioning = new(service, journal);
        Assert.ThrowsAsync<InvalidOperationException>(async () => await provisioning.CreateReservedAsync(reserved.OperationId));
        ExperimentalNativeProvisioning wrong = new(other, journal);
        Assert.ThrowsAsync<CryptographicException>(async () => await wrong.CreateReservedAsync(reserved.OperationId));
        Assert.That(service.CreateCount, Is.Zero);
        Assert.That(other.CreateCount, Is.Zero);
    }

    [Test]
    public async Task MissingReservedKeyIsNotRecreated()
    {
        using TestService service = new();
        NativeProvisioningRecord claimed = Reserve(service).ClaimCreation();
        TestJournal journal = new(claimed);
        ExperimentalNativeProvisioning provisioning = new(service, journal);
        Assert.That(await provisioning.InspectUncertainAsync(claimed.OperationId), Is.Null);
        Assert.ThrowsAsync<CryptographicException>(async () => await provisioning.ConfirmAsync(claimed.OperationId, "unknown"));
        Assert.That(service.CreateCount, Is.Zero);
    }

    [Test]
    public void AbandonedReservationIsTerminal()
    {
        using TestService service = new();
        NativeProvisioningRecord reserved = Reserve(service);
        NativeProvisioningRecord abandoned = reserved.Abandon();
        Assert.That(abandoned.State, Is.EqualTo(NativeProvisioningState.Abandoned));
        Assert.That(abandoned.NativeKeyId, Is.EqualTo(reserved.NativeKeyId));
        Assert.That(abandoned.Revision, Is.EqualTo(2));
        Assert.Throws<InvalidOperationException>(() => abandoned.ClaimCreation());
        Assert.Throws<InvalidOperationException>(() => abandoned.Abandon());
        Assert.Throws<ArgumentException>(() => new NativeProvisioningRecord(reserved.OperationId, reserved.InstallationId,
            reserved.Reference, reserved.NativeKeyId, 1, NativeProvisioningState.Confirmed));
    }

    private static NativeProvisioningRecord Reserve(TestService service) =>
        new(Guid.NewGuid(), Guid.NewGuid(), new KeyReference(service.ProviderId, KeyId.New(), new KeyVersion(1)),
            KeyId.New(), 1, NativeProvisioningState.Reserved);

    private sealed class TestJournal(NativeProvisioningRecord initial) : INativeProvisioningJournal
    {
        internal NativeProvisioningRecord Current { get; private set; } = initial;
        internal bool RejectAdvance { get; set; }
        public ValueTask<bool> TryReserveAsync(NativeProvisioningRecord reservation, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException("Single-record test double.");

        public ValueTask<NativeProvisioningRecord?> FindAsync(Guid operationId, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<NativeProvisioningRecord?>(operationId == Current.OperationId ? Current : null);

        public ValueTask<bool> TryAdvanceAsync(NativeProvisioningRecord expected, NativeProvisioningRecord successor,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (RejectAdvance || !ReferenceEquals(expected, Current))
            {
                return ValueTask.FromResult(false);
            }

            Current = successor;
            return ValueTask.FromResult(true);
        }
    }

    private sealed class TestService : INativeSigningKeyService, IDisposable
    {
        private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private NativeSigningKeyInfo? _info;
        public ProviderId ProviderId { get; } = ProviderId.New();
        internal int CreateCount { get; private set; }
        internal bool ThrowAfterCreate { get; init; }
        internal Action? OnCreate { get; set; }

        public ValueTask<NativeSigningKeyInfo> CreateAsync(KeyId keyId, CancellationToken cancellationToken = default)
        {
            OnCreate?.Invoke();
            CreateCount++;
            NativeSigningKeyInfo info = new(ProviderId, keyId, _key.ExportSubjectPublicKeyInfo());
            _info = info;
            if (ThrowAfterCreate)
            {
                throw new IOException("Synthetic uncertain native outcome.");
            }

            return ValueTask.FromResult(info);
        }

        public ValueTask<NativeSigningKeyInfo?> FindAsync(KeyId keyId, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(_info?.KeyId == keyId ? _info : null);

        public ValueTask<byte[]> SignAsync(KeyId keyId, ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public ValueTask DeleteAsync(KeyId keyId, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public void Dispose() => _key.Dispose();
    }
}
