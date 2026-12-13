using System.Security.Cryptography;

namespace Laveyana.Security.Maui.NativeKeys;

/// <summary>One-shot native creation and explicit recovery confirmation over an external journal.</summary>
/// <remarks>Experimental orchestration only. The caller must supply a trusted, durable, rollback-protected
/// journal and independently verify the public fingerprint. No default store, trust activation, deletion,
/// recovery fallback or production assurance is supplied. Coordinate concurrent operations externally;
/// abandonment does not cancel native creation already in progress.</remarks>
public sealed class ExperimentalNativeProvisioning
{
    private readonly INativeSigningKeyService _service;
    private readonly INativeProvisioningJournal _journal;

    /// <summary>Creates an explicitly composed provisioning helper.</summary>
    public ExperimentalNativeProvisioning(INativeSigningKeyService service, INativeProvisioningJournal journal)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        _journal = journal ?? throw new ArgumentNullException(nameof(journal));
    }

    /// <summary>Claims a previously reserved record before attempting native creation once.</summary>
    /// <remarks>Any failure after the claim leaves the journal uncertain. Do not retry creation;
    /// inspect the reserved native ID and explicitly confirm or abandon. A returned key is not trusted.</remarks>
    public async ValueTask<NativeSigningKeyInfo> CreateReservedAsync(Guid operationId,
        CancellationToken cancellationToken = default)
    {
        NativeProvisioningRecord current = await RequireRecordAsync(operationId, cancellationToken)
            .ConfigureAwait(false);
        NativeProvisioningRecord claimed = current.ClaimCreation();
        if (!await _journal.TryAdvanceAsync(current, claimed, cancellationToken).ConfigureAwait(false))
        {
            throw new InvalidOperationException("Provisioning reservation changed.");
        }

        cancellationToken.ThrowIfCancellationRequested();
        RequireProvider(claimed);
        NativeSigningKeyInfo info = await _service.CreateAsync(claimed.NativeKeyId, cancellationToken)
            .ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        RequireProvider(claimed);
        if (info is null || info.ProviderId != claimed.Reference.ProviderId || info.KeyId != claimed.NativeKeyId)
        {
            throw new CryptographicException("Native creation returned an unexpected key identity.");
        }

        return info;
    }

    /// <summary>Inspects the exact uncertain reservation without creating or trusting a missing key.</summary>
    public async ValueTask<NativeSigningKeyInfo?> InspectUncertainAsync(Guid operationId,
        CancellationToken cancellationToken = default)
    {
        NativeProvisioningRecord current = await RequireRecordAsync(operationId, cancellationToken)
            .ConfigureAwait(false);
        return await InspectAsync(current, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reopens the uncertain native key and atomically records an independently confirmed fingerprint.</summary>
    /// <remarks>A confirmed record does not activate the installation. Failure or cancellation requires
    /// authoritative journal reconciliation; no automatic retry or rollback is performed.</remarks>
    public async ValueTask<NativeProvisioningRecord> ConfirmAsync(Guid operationId, string confirmedFingerprint,
        CancellationToken cancellationToken = default)
    {
        NativeProvisioningRecord current = await RequireRecordAsync(operationId, cancellationToken)
            .ConfigureAwait(false);
        NativeSigningKeyInfo info = await InspectAsync(current, cancellationToken).ConfigureAwait(false)
            ?? throw new CryptographicException("Reserved native key is unavailable.");
        NativeProvisioningRecord next = current.Confirm(info, confirmedFingerprint);
        cancellationToken.ThrowIfCancellationRequested();
        if (!await _journal.TryAdvanceAsync(current, next, cancellationToken).ConfigureAwait(false))
        {
            throw new InvalidOperationException("Provisioning reservation changed.");
        }

        cancellationToken.ThrowIfCancellationRequested();
        return next;
    }

    private async ValueTask<NativeSigningKeyInfo?> InspectAsync(NativeProvisioningRecord current,
        CancellationToken cancellationToken)
    {
        if (current.State != NativeProvisioningState.CreationUncertain)
        {
            throw new InvalidOperationException("Only an uncertain creation may be inspected.");
        }

        cancellationToken.ThrowIfCancellationRequested();
        RequireProvider(current);
        NativeSigningKeyInfo? info = await _service.FindAsync(current.NativeKeyId, cancellationToken)
            .ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        RequireProvider(current);
        if (info is not null && (info.ProviderId != current.Reference.ProviderId || info.KeyId != current.NativeKeyId))
        {
            throw new CryptographicException("Native lookup returned an unexpected key identity.");
        }

        return info;
    }

    private async ValueTask<NativeProvisioningRecord> RequireRecordAsync(Guid operationId,
        CancellationToken cancellationToken)
    {
        if (operationId == Guid.Empty)
        {
            throw new ArgumentException("Defined operation ID required.", nameof(operationId));
        }

        cancellationToken.ThrowIfCancellationRequested();
        NativeProvisioningRecord? current = await _journal.FindAsync(operationId, cancellationToken)
            .ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (current is null || current.OperationId != operationId)
        {
            throw new InvalidOperationException("Provisioning reservation is unavailable.");
        }

        RequireProvider(current);
        return current;
    }

    private void RequireProvider(NativeProvisioningRecord current)
    {
        if (_service.ProviderId != current.Reference.ProviderId)
        {
            throw new CryptographicException("Provisioning provider identity mismatch.");
        }
    }
}
