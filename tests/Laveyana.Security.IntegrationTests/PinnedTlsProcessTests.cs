using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Laveyana.Security.Abstractions.Capabilities;
using Laveyana.Security.Abstractions.Identifiers;
using Laveyana.Security.Identity;
using NUnit.Framework;

namespace Laveyana.Security.IntegrationTests;

/// <summary>Separate-process mTLS test with disposable credentials, not production provisioning.</summary>
[TestFixture]
internal sealed class PinnedTlsProcessTests
{
    private const string WorkerMode = "LAVEYANA_TLS_TEST_WORKER";
    private const string PipeName = "LAVEYANA_TLS_TEST_PIPE";
    private const string RootCertificate = "LAVEYANA_TLS_TEST_ROOT";
    private const string ServerCertificate = "LAVEYANA_TLS_TEST_SERVER";
    private const string ClientFixture = "LAVEYANA_TLS_TEST_CLIENT_FIXTURE";
    private const string FixturePassword = "disposable-test-only";
    private const string ServerComponent = "com.laveyana.lavpulse";
    private const string ClientComponent = "com.laveyana.lavhub";

    [Test]
    [Category("Interprocess")]
    public async Task SeparateProcessMutualTlsAndRevocationRecheck()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux())
        {
            Assert.Ignore("Separate-process pipe acceptance requires Windows or Linux.");
            return;
        }

        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 root = CreateRoot(rootKey);
        using ECDsa serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 serverCertificate = CreateLeaf(root, serverKey, true);
        using X509Certificate2 clientCertificate = CreateLeaf(root, clientKey, false);
        VolatileInstallationTrustStore store = new();
        InstallationTrustBinding client = Bind(ClientComponent, clientCertificate);
        Assert.That(store.TryRegister(client, client.PublicKey.FingerprintSha256), Is.True);
        ExperimentalPinnedTlsPeer peer = new(store, client);
        string name = "laveyana-tls-" + Guid.NewGuid().ToString("N");
        using NamedPipeServerStream pipe = new(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        using CancellationTokenSource deadline = new(TimeSpan.FromSeconds(90));
        using Process child = StartWorker(name, root, serverCertificate, clientCertificate);
        Task<string> stdout = child.StandardOutput.ReadToEndAsync();
        Task<string> stderr = child.StandardError.ReadToEndAsync();
        try
        {
            await pipe.WaitForConnectionAsync(deadline.Token);
            using SslStream tls = new(pipe);
            await tls.AuthenticateAsServerAsync(peer.CreateServerOptions(serverCertificate, root), deadline.Token);
            Assert.That(tls.IsAuthenticated && tls.IsMutuallyAuthenticated && tls.IsEncrypted, Is.True);

            byte[] workerPidBytes = new byte[sizeof(int)];
            await tls.ReadExactlyAsync(workerPidBytes, deadline.Token);
            int workerPid = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(workerPidBytes);
            Assert.That(workerPid, Is.Positive);
            Assert.That(workerPid, Is.Not.EqualTo(Environment.ProcessId));
            Assert.That(peer.MatchesCurrentClientCertificate(tls.RemoteCertificate as X509Certificate2), Is.True);
            await tls.WriteAsync(new byte[] { 1 }, deadline.Token);

            // The next request must be denied after explicit revocation, even on a live TLS connection.
            Assert.That(store.TryRevoke(client.ComponentId, client.InstallationId, client.KeyReference), Is.True);
            byte[] request = new byte[1];
            await tls.ReadExactlyAsync(request, deadline.Token);
            Assert.That(request[0], Is.EqualTo(2));
            Assert.That(peer.MatchesCurrentClientCertificate(tls.RemoteCertificate as X509Certificate2), Is.False);
            await tls.WriteAsync(new byte[] { 0 }, deadline.Token);
            await child.WaitForExitAsync(deadline.Token);
            Assert.That(child.ExitCode, Is.Zero, "Independent TLS test worker failed.");
        }
        finally
        {
            if (!child.HasExited)
            {
                child.Kill(entireProcessTree: true);
                using CancellationTokenSource cleanup = new(TimeSpan.FromSeconds(10));
                await child.WaitForExitAsync(cleanup.Token);
            }

            // Drain redirected output to avoid pipe backpressure. Do not copy fixture credentials into logs.
            await Task.WhenAll(stdout, stderr);
        }
    }

    [Test]
    public async Task RunTlsWorker()
    {
        if (Environment.GetEnvironmentVariable(WorkerMode) != "1")
        {
            Assert.Ignore("Child entry point; exercised by the separate-process TLS test.");
            return;
        }

        using X509Certificate2 root = X509CertificateLoader.LoadCertificate(
            Convert.FromBase64String(Required(RootCertificate)));
        using X509Certificate2 server = X509CertificateLoader.LoadCertificate(
            Convert.FromBase64String(Required(ServerCertificate)));
        byte[] disposablePfx = Convert.FromBase64String(Required(ClientFixture));
        Environment.SetEnvironmentVariable(ClientFixture, null);
        X509Certificate2 client;
        try
        {
            // Schannel may require a temporary platform key container. Do not persist the fixture.
            client = X509CertificateLoader.LoadPkcs12(disposablePfx, FixturePassword,
                OperatingSystem.IsWindows() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(disposablePfx);
        }

        using (client)
        {
            VolatileInstallationTrustStore store = new();
            InstallationTrustBinding binding = Bind(ServerComponent, server);
            Assert.That(store.TryRegister(binding, binding.PublicKey.FingerprintSha256), Is.True);
            ExperimentalPinnedTlsPeer peer = new(store, binding);
            using CancellationTokenSource deadline = new(TimeSpan.FromSeconds(60));
            using NamedPipeClientStream pipe = new(".", Required(PipeName), PipeDirection.InOut,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            await pipe.ConnectAsync(deadline.Token);
            using SslStream tls = new(pipe);
            await tls.AuthenticateAsClientAsync(peer.CreateClientOptions(client, "localhost", root), deadline.Token);
            Assert.That(tls.IsAuthenticated && tls.IsMutuallyAuthenticated && tls.IsEncrypted, Is.True);
            Assert.That(peer.MatchesCurrentServerCertificate(tls.RemoteCertificate as X509Certificate2), Is.True);
            byte[] pid = new byte[sizeof(int)];
            System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(pid, Environment.ProcessId);
            await tls.WriteAsync(pid, deadline.Token);
            byte[] response = new byte[1];
            await tls.ReadExactlyAsync(response, deadline.Token);
            Assert.That(response[0], Is.EqualTo(1));
            await tls.WriteAsync(new byte[] { 2 }, deadline.Token);
            await tls.ReadExactlyAsync(response, deadline.Token);
            Assert.That(response[0], Is.Zero);
        }
    }

    private static Process StartWorker(string pipe, X509Certificate2 root, X509Certificate2 server,
        X509Certificate2 client)
    {
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? Path.GetFullPath(
            Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "..", "..", "..",
                OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet"));
        ProcessStartInfo start = new(host)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            WorkingDirectory = AppContext.BaseDirectory
        };
        start.ArgumentList.Add("vstest");
        start.ArgumentList.Add(typeof(PinnedTlsProcessTests).Assembly.Location);
        start.ArgumentList.Add("/TestCaseFilter:FullyQualifiedName~PinnedTlsProcessTests.RunTlsWorker");
        start.Environment[WorkerMode] = "1";
        start.Environment[PipeName] = pipe;
        start.Environment[RootCertificate] = Convert.ToBase64String(root.RawData);
        start.Environment[ServerCertificate] = Convert.ToBase64String(server.RawData);
        // Only a freshly generated, disposable test fixture crosses this boundary.
        // Never export an installation key or use this mechanism for production credentials.
        byte[] fixture = client.Export(X509ContentType.Pkcs12, FixturePassword);
        try
        {
            start.Environment[ClientFixture] = Convert.ToBase64String(fixture);
            return Process.Start(start) ?? throw new IOException("Unable to start TLS test worker.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fixture);
            start.Environment.Remove(ClientFixture);
        }
    }

    private static string Required(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException(string.Format(CultureInfo.InvariantCulture,
            "Missing TLS worker setting: {0}.", name));

    private static X509Certificate2 CreateRoot(ECDsa key)
    {
        CertificateRequest request = new("CN=Laveyana Disposable Process Test Root", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    private static X509Certificate2 CreateLeaf(X509Certificate2 root, ECDsa key, bool server)
    {
        CertificateRequest request = new(server ? "CN=localhost" : "CN=Laveyana Test Worker",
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
        // Only the server uses its private key for TLS in this process.
        // Leave the disposable client fixture exportable until StartWorker transfers it;
        // the worker itself imports a temporary non-exportable Windows credential.
        if (!OperatingSystem.IsWindows() || !server)
        {
            return certificate;
        }

        // Schannel rejects ephemeral private key handles. Import only this disposable
        // test fixture into a temporary user key container; never request PersistKeySet.
        using (certificate)
        {
            const string password = FixturePassword;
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
