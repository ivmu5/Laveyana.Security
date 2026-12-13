using Laveyana.Security.Abstractions.Identifiers;

namespace Laveyana.Security.Maui.NativeKeys;

/// <summary>Immutable provisioning journal entry for one installation and exact native key reservation.</summary>
/// <remarks>Only an independently reviewed authoritative store can establish freshness, uniqueness,
/// durable compare-and-swap and rollback protection. This record never authorizes signing or activates trust.</remarks>
public sealed class NativeProvisioningRecord
{
    /// <summary>Constructs or rehydrates a record; the store must independently validate its history.</summary>
    public NativeProvisioningRecord(Guid operationId, Guid installationId, KeyReference reference,
        KeyId nativeKeyId, long revision, NativeProvisioningState state, NativeSigningKeyBinding? binding = null)
    {
        if (operationId == Guid.Empty || installationId == Guid.Empty || !reference.IsDefined ||
            !nativeKeyId.IsDefined)
        {
            throw new ArgumentException("Defined reservation identities are required.");
        }

        bool valid = state switch
        {
            NativeProvisioningState.Reserved => revision == 1 && binding is null,
            NativeProvisioningState.CreationUncertain => revision == 2 && binding is null,
            NativeProvisioningState.Confirmed => revision == 3 && binding is not null &&
                binding.Reference == reference && binding.NativeKeyId == nativeKeyId,
            NativeProvisioningState.Abandoned => revision is 2 or 3 && binding is null,
            _ => false
        };
        if (!valid)
        {
            throw new ArgumentException("Invalid provisioning stage, revision or binding.");
        }

        OperationId = operationId;
        InstallationId = installationId;
        Reference = reference;
        NativeKeyId = nativeKeyId;
        Revision = revision;
        State = state;
        Binding = binding;
    }

    /// <summary>Gets the unique provisioning operation identifier.</summary>
    public Guid OperationId { get; }

    /// <summary>Gets the installation identifier, distinct from a process instance.</summary>
    public Guid InstallationId { get; }

    /// <summary>Gets the exact logical key version.</summary>
    public KeyReference Reference { get; }

    /// <summary>Gets the native ID reserved exclusively for this material version.</summary>
    public KeyId NativeKeyId { get; }

    /// <summary>Gets the journal revision, scoped to this operation.</summary>
    public long Revision { get; }

    /// <summary>Gets the provisioning stage.</summary>
    public NativeProvisioningState State { get; }

    /// <summary>Gets the confirmed mapping only in the Confirmed stage.</summary>
    public NativeSigningKeyBinding? Binding { get; }

    /// <summary>Creates a proposed successor before the one-shot native creation call.</summary>
    public NativeProvisioningRecord ClaimCreation()
    {
        if (State != NativeProvisioningState.Reserved)
        {
            throw new InvalidOperationException("Creation may be claimed only once.");
        }

        return Next(NativeProvisioningState.CreationUncertain);
    }

    /// <summary>Creates a proposed confirmed successor using an independently confirmed exact public pin.</summary>
    public NativeProvisioningRecord Confirm(NativeSigningKeyInfo info, string confirmedFingerprint)
    {
        ArgumentNullException.ThrowIfNull(info);
        if (State != NativeProvisioningState.CreationUncertain ||
            info.ProviderId != Reference.ProviderId || info.KeyId != NativeKeyId ||
            !string.Equals(info.PublicKey.FingerprintSha256, confirmedFingerprint, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Provisioning confirmation does not match the reservation.");
        }

        return Next(NativeProvisioningState.Confirmed,
            new NativeSigningKeyBinding(Reference, NativeKeyId, info.PublicKey));
    }

    /// <summary>Creates a terminal abandonment successor; never deletes or recycles a native key.</summary>
    public NativeProvisioningRecord Abandon()
    {
        if (State is not (NativeProvisioningState.Reserved or NativeProvisioningState.CreationUncertain))
        {
            throw new InvalidOperationException("Only a pending reservation can be abandoned.");
        }

        return Next(NativeProvisioningState.Abandoned);
    }

    private NativeProvisioningRecord Next(NativeProvisioningState state, NativeSigningKeyBinding? binding = null) =>
        new(OperationId, InstallationId, Reference, NativeKeyId, Revision + 1, state, binding);
}
