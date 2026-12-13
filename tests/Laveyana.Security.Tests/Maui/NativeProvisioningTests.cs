using System.Security.Cryptography;
using Laveyana.Security.Abstractions.Identifiers;
using Laveyana.Security.Identity;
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

    [Test]
    public async Task ActivationRequiresConfirmedLiveKeyAndExplicitPin()
    {
        using TestService service = new();
        NativeProvisioningRecord reserved = Reserve(service);
        TestJournal journal = new(reserved);
        ExperimentalNativeProvisioning provisioning = new(service, journal);
        VolatileInstallationTrustStore store = new();
        DateTimeOffset start = DateTimeOffset.UtcNow.AddMinutes(-1);
        DateTimeOffset end = start.AddHours(1);
        const string component = "com.laveyana.lavpulse";
        NativeSigningKeyInfo info = await provisioning.CreateReservedAsync(reserved.OperationId);
        Assert.ThrowsAsync<InvalidOperationException>(async () => await provisioning.TryActivateConfirmedAsync(
            reserved.OperationId, component, start, end, info.PublicKey.FingerprintSha256, store));
        await provisioning.ConfirmAsync(reserved.OperationId, info.PublicKey.FingerprintSha256);
        Assert.That(store.MatchesCurrentPin(component, reserved.InstallationId, reserved.Reference, info.PublicKey), Is.False);
        Assert.ThrowsAsync<InvalidOperationException>(async () => await provisioning.TryActivateConfirmedAsync(
            reserved.OperationId, component, start, end, "wrong", store));
        service.HideKey = true;
        Assert.ThrowsAsync<CryptographicException>(async () => await provisioning.TryActivateConfirmedAsync(
            reserved.OperationId, component, start, end, info.PublicKey.FingerprintSha256, store));
        service.HideKey = false;
        Assert.That(await provisioning.TryActivateConfirmedAsync(reserved.OperationId, component, start, end,
            info.PublicKey.FingerprintSha256, store), Is.True);
        Assert.That(store.MatchesCurrentPin(component, reserved.InstallationId, reserved.Reference, info.PublicKey), Is.True);
        Assert.That(store.TryRevoke(component, reserved.InstallationId, reserved.Reference), Is.True);
        Assert.That(await provisioning.TryActivateConfirmedAsync(reserved.OperationId, component, start, end,
            info.PublicKey.FingerprintSha256, store), Is.False);
    }

    [Test]
    public async Task ActivationRotatesOnlyExpectedVersionAndRejectsCrossInstallationLogicalKeyReuse()
    {
        using TestService service = new();
        NativeProvisioningRecord first = Reserve(service);
        TestJournal journal = new(first);
        ExperimentalNativeProvisioning provisioning = new(service, journal);
        VolatileInstallationTrustStore store = new();
        DateTimeOffset start = DateTimeOffset.UtcNow.AddMinutes(-1);
        DateTimeOffset end = start.AddHours(1);
        const string component = "com.laveyana.lavpulse";
        NativeSigningKeyInfo original = await provisioning.CreateReservedAsync(first.OperationId);
        await provisioning.ConfirmAsync(first.OperationId, original.PublicKey.FingerprintSha256);
        Assert.That(await provisioning.TryActivateConfirmedAsync(first.OperationId, component, start, end,
            original.PublicKey.FingerprintSha256, store), Is.True);

        // A separate reserved native ID and new material represent the next logical version.
        service.ReplaceTestMaterial();
        KeyReference secondReference = new(first.Reference.ProviderId, first.Reference.KeyId, new KeyVersion(2));
        NativeProvisioningRecord second = new(Guid.NewGuid(), first.InstallationId, secondReference,
            KeyId.New(), 1, NativeProvisioningState.Reserved);
        TestJournal secondJournal = new(second);
        ExperimentalNativeProvisioning rotation = new(service, secondJournal);
        NativeSigningKeyInfo replacement = await rotation.CreateReservedAsync(second.OperationId);
        await rotation.ConfirmAsync(second.OperationId, replacement.PublicKey.FingerprintSha256);
        Assert.That(store.TryActivate(component, Guid.NewGuid(), secondReference, replacement.PublicKey,
            start, end, replacement.PublicKey.FingerprintSha256), Is.False);
        Assert.That(await rotation.TryActivateConfirmedAsync(second.OperationId, component, start, end,
            replacement.PublicKey.FingerprintSha256, store, secondReference), Is.False);
        Assert.That(await rotation.TryActivateConfirmedAsync(second.OperationId, component, start, end,
            replacement.PublicKey.FingerprintSha256, store, first.Reference), Is.True);
        Assert.That(store.MatchesCurrentPin(component, first.InstallationId, first.Reference, original.PublicKey), Is.False);
        Assert.That(store.MatchesCurrentPin(component, second.InstallationId, secondReference, replacement.PublicKey), Is.True);
        Assert.That(await rotation.TryActivateConfirmedAsync(second.OperationId, component, start, end,
            replacement.PublicKey.FingerprintSha256, store, first.Reference), Is.False);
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
        private ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private NativeSigningKeyInfo? _info;
        public ProviderId ProviderId { get; } = ProviderId.New();
        internal int CreateCount { get; private set; }
        internal bool ThrowAfterCreate { get; init; }
        internal Action? OnCreate { get; set; }
        internal bool HideKey { get; set; }

        internal void ReplaceTestMaterial()
        {
            _key.Dispose();
            _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            _info = null;
        }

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
            ValueTask.FromResult(!HideKey && _info?.KeyId == keyId ? _info : null);

        public ValueTask<byte[]> SignAsync(KeyId keyId, ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public ValueTask DeleteAsync(KeyId keyId, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public void Dispose() => _key.Dispose();
    }
}
