using Laveyana.Security.Abstractions.Capabilities;
using Laveyana.Security.Abstractions.Identifiers;

namespace Laveyana.Security.Abstractions.Providers;

/// <summary>Explicit test/pilot port for activating a locally confirmed installation pin.</summary>
/// <remarks>
/// Not an authentication or production persistence contract. The trusted local caller
/// independently verifies component assignment and fingerprint. Implementations must atomically
/// register or rotate the pin, reject stale references and retain history within their lifetime.
/// A successful result grants no operation permissions. No default implementation is selected.
/// </remarks>
public interface IExperimentalInstallationTrustActivation
{
    /// <summary>Registers a new installation when expectedReference is null, otherwise rotates the exact current reference.</summary>
    /// <remarks>False means no mutation. Exceptions may require reconciliation. A revoked or expired
    /// identity must not be reactivated, nor may old key material be reused.</remarks>
    bool TryActivate(string componentId, Guid installationId, KeyReference reference,
        P256PublicKey publicKey, DateTimeOffset notBefore, DateTimeOffset expiresAt,
        string confirmedFingerprint, KeyReference? expectedReference = null);
}
