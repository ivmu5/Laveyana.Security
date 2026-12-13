using System.Security.Cryptography;
using Laveyana.Security.Abstractions.Capabilities;
using Laveyana.Security.Abstractions.Identifiers;
using Laveyana.Security.Identity;
using NUnit.Framework;

namespace Laveyana.Security.Tests;

/// <summary>Process-local pin lifecycle tests; no persistent or device acceptance is implied.</summary>
[TestFixture]
public sealed class VolatileInstallationTrustStoreTests
{
    private const string Component = "com.laveyana.lavpulse";
    private static readonly DateTimeOffset Start = DateTimeOffset.UnixEpoch;

    /// <summary>Registration requires explicit matching confirmation and rejects duplicates and unknown peers.</summary>
    [Test]
    public void RegistrationIsExplicitAndRejectsDuplicateIdentityOrKey()
    {
        VolatileInstallationTrustStore store = new(clock: new TestClock(Start));
        InstallationTrustBinding first = Create();
        Assert.That(Matches(store, first), Is.False);
        Assert.That(store.TryRegister(first, "unconfirmed"), Is.False);
        Assert.That(Matches(store, first), Is.False);
        Assert.That(Register(store, first), Is.True);
        Assert.That(Register(store, first), Is.False);
        Assert.That(Matches(store, first), Is.True);
        InstallationTrustBinding sameInstallation = Create(first.InstallationId);
        Assert.That(Register(store, sameInstallation), Is.False);
        InstallationTrustBinding samePin = new("com.laveyana.lavosc", Guid.NewGuid(),
            NewReference(), first.PublicKey, Start, Start.AddHours(1), false);
        Assert.That(Register(store, samePin), Is.False);
        InstallationTrustBinding sameReference = Create(reference: first.KeyReference);
        Assert.That(Register(store, sameReference), Is.False);
        Assert.That(Matches(store, samePin), Is.False);
    }

    /// <summary>Rotation replaces the old pin without allowing rollback or stale revocation.</summary>
    [Test]
    public void RotationIsExactAndIrreversibleWithinStore()
    {
        VolatileInstallationTrustStore store = new(clock: new TestClock(Start));
        InstallationTrustBinding first = Create();
        InstallationTrustBinding next = RotateCandidate(first, 2);
        Assert.That(Register(store, first), Is.True);
        Assert.That(store.TryRotate(first.KeyReference, next, "wrong"), Is.False);
        Assert.That(store.TryRotate(first.KeyReference, next, next.PublicKey.FingerprintSha256), Is.True);
        Assert.That(Matches(store, first), Is.False);
        Assert.That(Matches(store, next), Is.True);
        Assert.That(store.TryRotate(next.KeyReference, first, first.PublicKey.FingerprintSha256), Is.False);
        Assert.That(store.TryRevoke(Component, first.InstallationId, first.KeyReference), Is.False);
        Assert.That(store.TryRevoke(Component, next.InstallationId, next.KeyReference), Is.True);
        Assert.That(store.TryRevoke(Component, next.InstallationId, next.KeyReference), Is.True);
        Assert.That(Matches(store, next), Is.False);
        InstallationTrustBinding later = RotateCandidate(next, 3);
        Assert.That(store.TryRotate(next.KeyReference, later, later.PublicKey.FingerprintSha256), Is.False);
        Assert.That(Register(store, later), Is.False);
    }

    /// <summary>Time and history bounds fail closed while revocation remains available.</summary>
    [Test]
    public void ExpiryAndHistoryBudgetDoNotPermitFallback()
    {
        TestClock clock = new(Start.AddTicks(-1));
        VolatileInstallationTrustStore store = new(1, clock);
        InstallationTrustBinding first = Create();
        Assert.That(Register(store, first), Is.False);
        clock.Now = Start;
        Assert.That(Register(store, first), Is.True);
        Assert.That(Register(store, Create()), Is.False);
        InstallationTrustBinding replacement = RotateCandidate(first, 2);
        Assert.That(store.TryRotate(first.KeyReference, replacement, replacement.PublicKey.FingerprintSha256), Is.False);
        Assert.That(Matches(store, first), Is.True);
        clock.Now = first.ExpiresAt;
        Assert.That(Matches(store, first), Is.False);
        Assert.That(store.TryRevoke(Component, first.InstallationId, first.KeyReference), Is.True);
        clock.Now = Start;
        Assert.That(Matches(store, first), Is.False);
    }

    /// <summary>An observed backward clock step must not resurrect an expired pin.</summary>
    [Test]
    public void ClockRegressionCannotResurrectExpiredPin()
    {
        TestClock clock = new(Start);
        VolatileInstallationTrustStore store = new(clock: clock);
        InstallationTrustBinding first = Create();
        Assert.That(Register(store, first), Is.True);
        clock.Now = first.ExpiresAt;
        Assert.That(Matches(store, first), Is.False);
        clock.Now = Start;
        Assert.That(Matches(store, first), Is.False);
        Assert.That(Register(store, Create()), Is.False);
        Assert.That(store.TryRevoke(Component, first.InstallationId, first.KeyReference), Is.True);
    }

    /// <summary>Competing rotations against one expected key cannot both succeed.</summary>
    [Test]
    public async Task CompetingRotationsHaveOneWinner()
    {
        VolatileInstallationTrustStore store = new(clock: new TestClock(Start));
        InstallationTrustBinding first = Create();
        InstallationTrustBinding second = RotateCandidate(first, 2);
        InstallationTrustBinding third = RotateCandidate(first, 3);
        Assert.That(Register(store, first), Is.True);
        Task<bool> a = Task.Run(() => store.TryRotate(first.KeyReference, second, second.PublicKey.FingerprintSha256));
        Task<bool> b = Task.Run(() => store.TryRotate(first.KeyReference, third, third.PublicKey.FingerprintSha256));
        bool[] outcomes = await Task.WhenAll(a, b);
        Assert.That(outcomes.Count(value => value), Is.EqualTo(1));
        Assert.That(Matches(store, first), Is.False);
        Assert.That(Matches(store, second), Is.EqualTo(outcomes[0]));
        Assert.That(Matches(store, third), Is.EqualTo(outcomes[1]));
    }

    /// <summary>Rotation cannot change the component or logical key, or reuse historical public material.</summary>
    [Test]
    public void RotationRejectsIdentityChangesAndHistoricalMaterial()
    {
        VolatileInstallationTrustStore store = new(clock: new TestClock(Start));
        InstallationTrustBinding first = Create();
        Assert.That(Register(store, first), Is.True);
        InstallationTrustBinding differentKey = Create(first.InstallationId);
        Assert.That(store.TryRotate(first.KeyReference, differentKey, differentKey.PublicKey.FingerprintSha256), Is.False);
        InstallationTrustBinding next = RotateCandidate(first, 2);
        InstallationTrustBinding differentComponent = new("com.laveyana.lavosc", next.InstallationId,
            next.KeyReference, next.PublicKey, Start, Start.AddHours(1), false);
        Assert.That(store.TryRotate(first.KeyReference, differentComponent, next.PublicKey.FingerprintSha256), Is.False);
        Assert.That(store.TryRotate(first.KeyReference, next, next.PublicKey.FingerprintSha256), Is.True);
        InstallationTrustBinding reuse = new(Component, first.InstallationId,
            new KeyReference(first.KeyReference.ProviderId, first.KeyReference.KeyId, new KeyVersion(3)),
            first.PublicKey, Start, Start.AddHours(1), false);
        Assert.That(store.TryRotate(next.KeyReference, reuse, reuse.PublicKey.FingerprintSha256), Is.False);
        Assert.That(Matches(store, next), Is.True);
    }

    private static bool Register(VolatileInstallationTrustStore store, InstallationTrustBinding binding) =>
        store.TryRegister(binding, binding.PublicKey.FingerprintSha256);

    private static bool Matches(VolatileInstallationTrustStore store, InstallationTrustBinding binding) =>
        store.MatchesCurrentPin(binding.ComponentId, binding.InstallationId, binding.KeyReference, binding.PublicKey);

    private static KeyReference NewReference() => new(ProviderId.New(), KeyId.New(), new KeyVersion(1));

    private static InstallationTrustBinding Create(Guid? installationId = null, KeyReference? reference = null)
    {
        using ECDsa signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new InstallationTrustBinding(Component, installationId ?? Guid.NewGuid(),
            reference ?? NewReference(), new P256PublicKey(signer.ExportSubjectPublicKeyInfo()),
            Start, Start.AddHours(1), false);
    }

    private static InstallationTrustBinding RotateCandidate(InstallationTrustBinding first, long version) =>
        Create(first.InstallationId, new KeyReference(first.KeyReference.ProviderId,
            first.KeyReference.KeyId, new KeyVersion(version)));

    private sealed class TestClock(DateTimeOffset now) : TimeProvider
    {
        internal DateTimeOffset Now { get; set; } = now;

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
