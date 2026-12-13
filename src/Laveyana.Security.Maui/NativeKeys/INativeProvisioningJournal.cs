namespace Laveyana.Security.Maui.NativeKeys;

/// <summary>Contract for an externally reviewed authoritative provisioning journal.</summary>
/// <remarks>
/// Implementations must durably and atomically reserve unique operation, exact reference and
/// provider/native ID combinations, retain tombstones, validate immutable identity fields and
/// legal transitions, and reject rollback. No built-in implementation or production acceptance
/// is implied. Exceptions and cancellation may mean an uncertain commit; never retry creation
/// blindly. A confirmed mapping is not an active trust binding or authorization.
/// </remarks>
public interface INativeProvisioningJournal
{
    /// <summary>Reserves a new revision-one record atomically; false means definitive conflict.</summary>
    ValueTask<bool> TryReserveAsync(NativeProvisioningRecord reservation, CancellationToken cancellationToken = default);

    /// <summary>Reads the current authoritative record; null is authoritative absence, not an unavailable store.</summary>
    ValueTask<NativeProvisioningRecord?> FindAsync(Guid operationId, CancellationToken cancellationToken = default);

    /// <summary>Atomically compares the exact expected record and commits a valid successor; false means no commit.</summary>
    ValueTask<bool> TryAdvanceAsync(NativeProvisioningRecord expected, NativeProvisioningRecord successor,
        CancellationToken cancellationToken = default);
}
