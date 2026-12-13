using System.Security.Cryptography;

namespace Laveyana.Security.Maui.NativeKeys;

/// <summary>Experimental, pinned native signing access for an explicitly provisioned exact key mapping.</summary>
/// <remarks>
/// This is not a versioned provider executor or authoritative lifecycle manager. It does not enforce
/// persistent revocation, create keys, delete keys, or provide TLS credentials. The caller must
/// validate the current authoritative mapping and authorization before and after each operation,
/// serialize lifecycle changes as needed, and domain-separate all signed messages.
/// Native metadata may change across calls; output is independently verified against the pinned key.
/// </remarks>
public sealed class PinnedNativeSigningKey
{
    private const int MaximumMessageLength = 1024 * 1024;
    private readonly INativeSigningKeyService _service;

    /// <summary>Constructs access for one mapping; no native operations or automatic enrollment occur.</summary>
    public PinnedNativeSigningKey(INativeSigningKeyService service, NativeSigningKeyBinding binding)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        Binding = binding ?? throw new ArgumentNullException(nameof(binding));
        if (service.ProviderId != binding.Reference.ProviderId)
        {
            throw new ArgumentException("Native service does not own the bound provider identity.", nameof(service));
        }
    }

    /// <summary>Gets the immutable mapping supplied by the provisioning authority.</summary>
    public NativeSigningKeyBinding Binding { get; }

    /// <summary>Reopens the exact existing native key and validates its pinned public material.</summary>
    /// <remarks>Missing or replaced keys cause failure; no key is created or substituted.
    /// The result is a point-in-time consistency check, not authorization or attestation.</remarks>
    public async ValueTask<NativeSigningKeyInfo> ReopenAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        RequireProvider();
        NativeSigningKeyInfo? info = await _service.FindAsync(Binding.NativeKeyId, cancellationToken)
            .ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        RequireProvider();
        if (info is null || !Binding.Matches(info))
        {
            throw new CryptographicException("Bound native key is unavailable or does not match the provisioned pin.");
        }

        return info;
    }

    /// <summary>Signs a bounded snapshot using the mapped native key and independently verifies the result.</summary>
    /// <remarks>Only a fresh caller-owned signature array is returned. Provider failure, cancellation,
    /// mismatched output or a changed key observed on reopen causes failure. No private material is exported.
    /// This does not prevent an already-started signing operation or enforce authoritative revocation.</remarks>
    public async ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> message,
        CancellationToken cancellationToken = default)
    {
        if (message.Length > MaximumMessageLength)
        {
            throw new ArgumentOutOfRangeException(nameof(message));
        }

        cancellationToken.ThrowIfCancellationRequested();
        byte[] snapshot = message.ToArray();
        byte[]? signature = null;
        byte[]? providerInput = null;
        byte[]? result = null;
        try
        {
            await ReopenAsync(cancellationToken).ConfigureAwait(false);
            // Keep the verification snapshot independent of the provider's input buffer.
            providerInput = (byte[])snapshot.Clone();
            signature = await _service.SignAsync(Binding.NativeKeyId, providerInput, cancellationToken)
                .ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (signature is null || signature.Length != 64)
            {
                throw new CryptographicException("Native signer returned an invalid signature length.");
            }

            result = (byte[])signature.Clone();
            await ReopenAsync(cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (!Binding.PublicKey.VerifySignature(snapshot, result))
            {
                throw new CryptographicException("Native signature does not match the provisioned public key.");
            }

            byte[] verified = result;
            result = null;
            return verified;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(snapshot);
            if (result is not null)
            {
                CryptographicOperations.ZeroMemory(result);
            }

            if (providerInput is not null)
            {
                CryptographicOperations.ZeroMemory(providerInput);
            }

            if (signature is not null)
            {
                CryptographicOperations.ZeroMemory(signature);
            }
        }
    }

    private void RequireProvider()
    {
        if (_service.ProviderId != Binding.Reference.ProviderId)
        {
            throw new CryptographicException("Native provider identity changed.");
        }
    }
}
