using System.IO.Pipes;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Laveyana.Security.Abstractions.Capabilities;
using Laveyana.Security.Abstractions.Identifiers;
using Laveyana.Security.Identity;
using NUnit.Framework;

namespace Laveyana.Security.Tests;

/// <summary>Disposable certificate tests; no persistent device key or cross-process acceptance is implied.</summary>
[TestFixture]
public sealed class ExperimentalPinnedTlsPeerTests
{
    /// <summary>Authenticates both peers through real SslStream over a local duplex pipe.</summary>
    [Test]
    public async Task MutuallyAuthenticatesPinnedPeersAndRejectsRevokedPin()
    {
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 root = CreateRoot(rootKey);
        using ECDsa serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 serverCertificate = CreateLeaf(root, serverKey, true);
        using X509Certificate2 clientCertificate = CreateLeaf(root, clientKey, false);
        VolatileInstallationTrustStore store = new();
        InstallationTrustBinding server = Bind("com.laveyana.lavpulse", serverCertificate);
        InstallationTrustBinding client = Bind("com.laveyana.lavhub", clientCertificate);
        Assert.That(store.TryRegister(server, server.PublicKey.FingerprintSha256), Is.True);
        Assert.That(store.TryRegister(client, client.PublicKey.FingerprintSha256), Is.True);
        ExperimentalPinnedTlsPeer clientPeer = new(store, server);
        ExperimentalPinnedTlsPeer serverPeer = new(store, client);

        string pipe = "laveyana-test-" + Guid.NewGuid().ToString("N");
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30));
        using NamedPipeServerStream serverPipe = new(pipe, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using NamedPipeClientStream clientPipe = new(".", pipe, PipeDirection.InOut, PipeOptions.Asynchronous);
        Task waiting = serverPipe.WaitForConnectionAsync(timeout.Token);
        await clientPipe.ConnectAsync(timeout.Token);
        await waiting;
        using SslStream serverTls = new(serverPipe);
        using SslStream clientTls = new(clientPipe);
        await Task.WhenAll(
            serverTls.AuthenticateAsServerAsync(serverPeer.CreateServerOptions(serverCertificate, root), timeout.Token),
            clientTls.AuthenticateAsClientAsync(clientPeer.CreateClientOptions(clientCertificate, "localhost", root), timeout.Token));

        Assert.That(serverTls.IsMutuallyAuthenticated && clientTls.IsMutuallyAuthenticated, Is.True);
        Assert.That(serverTls.IsEncrypted && clientTls.IsEncrypted, Is.True);
        byte[] expected = "disposable test message"u8.ToArray();
        byte[] received = new byte[expected.Length];
        // Named pipes can block writes until the peer consumes buffered bytes.
        // Start both directions of this exchange before awaiting either operation.
        Task receive = serverTls.ReadExactlyAsync(received, timeout.Token).AsTask();
        Task send = clientTls.WriteAsync(expected.AsMemory(), timeout.Token).AsTask();
        await Task.WhenAll(receive, send);
        Assert.That(received, Is.EqualTo(expected));
        Assert.That(serverPeer.MatchesCurrentClientCertificate(serverTls.RemoteCertificate as X509Certificate2), Is.True);
        Assert.That(store.TryRevoke(client.ComponentId, client.InstallationId, client.KeyReference), Is.True);
        Assert.That(serverPeer.MatchesCurrentClientCertificate(serverTls.RemoteCertificate as X509Certificate2), Is.False);
    }

    /// <summary>Rejects missing, unknown, mismatched and wrong-role certificates.</summary>
    [Test]
    public void PinAndRoleChecksAreIndependentOfChainTrust()
    {
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 root = CreateRoot(rootKey);
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 server = CreateLeaf(root, key, true);
        using X509Certificate2 client = CreateLeaf(root, key, false);
        using X509Certificate2 wrong = CreateLeaf(root, wrongKey, true);
        VolatileInstallationTrustStore store = new();
        InstallationTrustBinding binding = Bind("com.laveyana.lavpulse", server);
        ExperimentalPinnedTlsPeer peer = new(store, binding);
        Assert.That(peer.MatchesCurrentServerCertificate(server), Is.False);
        Assert.That(store.TryRegister(binding, binding.PublicKey.FingerprintSha256), Is.True);
        Assert.That(peer.MatchesCurrentServerCertificate(null), Is.False);
        Assert.That(peer.MatchesCurrentServerCertificate(root), Is.False);
        Assert.That(peer.MatchesCurrentServerCertificate(wrong), Is.False);
        Assert.That(peer.MatchesCurrentServerCertificate(client), Is.False);
        Assert.That(peer.MatchesCurrentClientCertificate(server), Is.False);
        Assert.That(peer.MatchesCurrentServerCertificate(server), Is.True);
        Assert.Throws<ArgumentException>(() => peer.CreateServerOptions(client, root));
        Assert.Throws<ArgumentException>(() => peer.CreateClientOptions(server, "localhost", root));
    }

    /// <summary>Callback must never override chain errors, name mismatch, or missing certificate errors.</summary>
    [Test]
    public void CallbackRejectsPlatformErrorsEvenWithMatchingPin()
    {
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 root = CreateRoot(rootKey);
        using ECDsa serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 server = CreateLeaf(root, serverKey, true);
        using X509Certificate2 client = CreateLeaf(root, clientKey, false);
        VolatileInstallationTrustStore store = new();
        InstallationTrustBinding binding = Bind("com.laveyana.lavpulse", server);
        Assert.That(store.TryRegister(binding, binding.PublicKey.FingerprintSha256), Is.True);
        ExperimentalPinnedTlsPeer peer = new(store, binding);
        SslClientAuthenticationOptions options = peer.CreateClientOptions(client, "localhost", root);
        using X509Chain chain = new();
        chain.ChainPolicy = options.CertificateChainPolicy!;
        Assert.That(chain.Build(server), Is.True);
        RemoteCertificateValidationCallback callback = options.RemoteCertificateValidationCallback!;
        Assert.That(callback(this, server, chain, SslPolicyErrors.None), Is.True);
        Assert.That(callback(this, server, chain, SslPolicyErrors.RemoteCertificateNameMismatch), Is.False);
        Assert.That(callback(this, server, chain, SslPolicyErrors.RemoteCertificateChainErrors), Is.False);
        Assert.That(callback(this, null, null, SslPolicyErrors.RemoteCertificateNotAvailable), Is.False);
        Assert.That(callback(this, server, null, SslPolicyErrors.None), Is.False);
        Assert.That(options.AllowTlsResume, Is.False);
        Assert.That(options.AllowRenegotiation, Is.False);
    }

    private static X509Certificate2 CreateRoot(ECDsa key)
    {
        CertificateRequest request = new("CN=Laveyana Disposable Test Root", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    private static X509Certificate2 CreateLeaf(X509Certificate2 root, ECDsa key, bool server)
    {
        CertificateRequest request = new(server ? "CN=localhost" : "CN=Laveyana Test Client",
            key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid(server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2") }, true));
        if (server)
        {
            SubjectAlternativeNameBuilder san = new();
            san.AddDnsName("localhost");
            request.CertificateExtensions.Add(san.Build());
        }

        using X509Certificate2 publicCertificate = request.Create(root, DateTimeOffset.UtcNow.AddHours(-1),
            DateTimeOffset.UtcNow.AddHours(1), RandomNumberGenerator.GetBytes(16));
        X509Certificate2 certificate = publicCertificate.CopyWithPrivateKey(key);
        if (!OperatingSystem.IsWindows())
        {
            return certificate;
        }

        // Schannel rejects ephemeral private key handles. Import only this disposable
        // test fixture into a temporary user key container; never request PersistKeySet.
        using (certificate)
        {
            const string password = "disposable-test-only";
            byte[] pfx = certificate.Export(X509ContentType.Pkcs12, password);
            try
            {
                return X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.DefaultKeySet);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pfx);
            }
        }
    }

    private static InstallationTrustBinding Bind(string component, X509Certificate2 certificate) =>
        new(component, Guid.NewGuid(), new KeyReference(ProviderId.New(), KeyId.New(), new KeyVersion(1)),
            new P256PublicKey(certificate.PublicKey.ExportSubjectPublicKeyInfo()),
            DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(30), false);
}
