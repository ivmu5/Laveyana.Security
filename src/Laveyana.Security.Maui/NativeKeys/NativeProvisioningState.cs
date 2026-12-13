namespace Laveyana.Security.Maui.NativeKeys;

/// <summary>Durable provisioning journal stages; not a trust or authorization decision.</summary>
public enum NativeProvisioningState
{
    /// <summary>A unique native ID has been reserved but creation has not been claimed.</summary>
    Reserved = 1,
    /// <summary>Creation was claimed; the native operation may or may not have completed.</summary>
    CreationUncertain = 2,
    /// <summary>The independently confirmed public key is recorded; activation is separate.</summary>
    Confirmed = 3,
    /// <summary>The reservation is permanently abandoned; its IDs must never be reused.</summary>
    Abandoned = 4
}
