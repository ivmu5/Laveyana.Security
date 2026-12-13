using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Laveyana.Security.Abstractions.Capabilities;

namespace Laveyana.Security.Identity;

/// <summary>Explicit test/pilot TLS options and current-pin checks for one expected peer.</summary>
/// <remarks>
/// Not a production credential provider. Requires a separately trusted local root and an
/// explicitly provisioned volatile binding. Certificate revocation checking is disabled for
/// offline disposable test certificates; pin revocation is independent and must be checked
/// on every request. A pin match alone is not evidence of TLS possession.
/// Options, certificates and stream lifetime remain the caller's responsibility.
/// Never use these options as a fallback for unavailable production credentials.
/// </remarks>
public sealed class ExperimentalPinnedTlsPeer
{
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";
    private readonly VolatileInstallationTrustStore _store;
    private readonly InstallationTrustBinding _expectedPeer;

    /// <summary>Captures the expected peer identity and current-pin source without granting trust.</summary>
    public ExperimentalPinnedTlsPeer(VolatileInstallationTrustStore store, InstallationTrustBinding expectedPeer)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _expectedPeer = expectedPeer ?? throw new ArgumentNullException(nameof(expectedPeer));
    }

    /// <summary>Creates client options requiring TLS 1.2/1.3, a local client credential and a pinned server.</summary>
    /// <remarks>The root must be obtained independently of the remote connection. TargetHost is
    /// checked by the platform; it is not the component identity. Do not modify the returned
    /// options to bypass validation. Keep certificates alive for the entire handshake.</remarks>
    public SslClientAuthenticationOptions CreateClientOptions(X509Certificate2 localCertificate,
        string targetHost, X509Certificate2 trustedRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(targetHost);
        RequireLocalCredential(localCertificate, ClientAuthentication);
        return new SslClientAuthenticationOptions
        {
            TargetHost = targetHost,
            ClientCertificates = new X509CertificateCollection { localCertificate },
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            AllowRenegotiation = false,
            AllowTlsResume = false,
            CertificateChainPolicy = CreateOfflineTestPolicy(trustedRoot, ServerAuthentication),
            RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                ValidateRemote(certificate, chain, errors, ServerAuthentication)
        };
    }

    /// <summary>Creates server options requiring TLS 1.2/1.3, a local server credential and a pinned client.</summary>
    /// <remarks>Require successful mutual authentication before dispatching any application data.
    /// Keep certificates alive for the entire handshake. The root must be provisioned locally.</remarks>
    public SslServerAuthenticationOptions CreateServerOptions(X509Certificate2 localCertificate,
        X509Certificate2 trustedRoot)
    {
        RequireLocalCredential(localCertificate, ServerAuthentication);
        return new SslServerAuthenticationOptions
        {
            ServerCertificate = localCertificate,
            ClientCertificateRequired = true,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            AllowRenegotiation = false,
            AllowTlsResume = false,
            CertificateChainPolicy = CreateOfflineTestPolicy(trustedRoot, ClientAuthentication),
            RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                ValidateRemote(certificate, chain, errors, ClientAuthentication)
        };
    }

    /// <summary>Rechecks a previously authenticated server certificate against the current pin and role.</summary>
    /// <remarks>Not a replacement for successful TLS chain/name validation. Use the actual authenticated
    /// remote certificate, not a certificate supplied in an application payload.</remarks>
    public bool MatchesCurrentServerCertificate(X509Certificate2? certificate) =>
        MatchesCurrentCertificate(certificate, ServerAuthentication);

    /// <summary>Rechecks a previously authenticated client certificate against the current pin and role.</summary>
    /// <remarks>A false result requires rejecting the request and closing the affected session.</remarks>
    public bool MatchesCurrentClientCertificate(X509Certificate2? certificate) =>
        MatchesCurrentCertificate(certificate, ClientAuthentication);

    private bool ValidateRemote(X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors,
        string requiredRole)
    {
        if (errors != SslPolicyErrors.None || certificate is not X509Certificate2 leaf ||
            chain is null || chain.ChainElements.Count == 0 ||
            chain.ChainStatus.Any(status => status.Status != X509ChainStatusFlags.NoError))
        {
            return false;
        }

        return chain.ChainElements[0].Certificate.RawData.AsSpan().SequenceEqual(leaf.RawData) &&
            MatchesCurrentCertificate(leaf, requiredRole);
    }

    private bool MatchesCurrentCertificate(X509Certificate2? certificate, string requiredRole)
    {
        if (_expectedPeer.IsRevoked || certificate is null)
        {
            return false;
        }

        P256PublicKey? key = ReadRoleKey(certificate, requiredRole);
        return key is not null && _expectedPeer.PublicKey.Matches(key) &&
            _store.MatchesCurrentPin(_expectedPeer.ComponentId, _expectedPeer.InstallationId,
                _expectedPeer.KeyReference, key);
    }

    private static void RequireLocalCredential(X509Certificate2 certificate, string role)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (!certificate.HasPrivateKey || ReadRoleKey(certificate, role) is null)
        {
            throw new ArgumentException("A currently valid P-256 credential with the required TLS role is required.",
                nameof(certificate));
        }
    }

    private static P256PublicKey? ReadRoleKey(X509Certificate2 certificate, string requiredRole)
    {
        try
        {
            DateTime now = DateTime.UtcNow;
            if (now < certificate.NotBefore.ToUniversalTime() || now >= certificate.NotAfter.ToUniversalTime())
            {
                return null;
            }

            X509Extension? constraints = FindSingleExtension(certificate, "2.5.29.19");
            X509Extension? usage = FindSingleExtension(certificate, "2.5.29.15");
            X509Extension? eku = FindSingleExtension(certificate, "2.5.29.37");
            if (constraints is null || usage is null || eku is null ||
                new X509BasicConstraintsExtension(constraints, constraints.Critical).CertificateAuthority ||
                (new X509KeyUsageExtension(usage, usage.Critical).KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0)
            {
                return null;
            }

            OidCollection purposes = new X509EnhancedKeyUsageExtension(eku, eku.Critical).EnhancedKeyUsages;
            if (purposes.Count != 1 || !string.Equals(purposes[0].Value, requiredRole, StringComparison.Ordinal))
            {
                return null;
            }

            return new P256PublicKey(certificate.PublicKey.ExportSubjectPublicKeyInfo());
        }
        catch (CryptographicException)
        {
            return null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static X509Extension? FindSingleExtension(X509Certificate2 certificate, string oid)
    {
        X509Extension? result = null;
        foreach (X509Extension extension in certificate.Extensions)
        {
            if (string.Equals(extension.Oid?.Value, oid, StringComparison.Ordinal))
            {
                if (result is not null)
                {
                    return null;
                }

                result = extension;
            }
        }

        return result;
    }

    private static X509ChainPolicy CreateOfflineTestPolicy(X509Certificate2 root, string requiredRole)
    {
        ArgumentNullException.ThrowIfNull(root);
        X509ChainPolicy policy = new()
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            VerificationFlags = X509VerificationFlags.NoFlag,
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true
        };
        policy.CustomTrustStore.Add(root);
        policy.ApplicationPolicy.Add(new Oid(requiredRole));
        return policy;
    }
}
