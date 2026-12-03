using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Credfeto.Keys.DataStore.FileSystem.Config;
using Credfeto.Keys.DataStore.Interfaces;
using Credfeto.Keys.DataStore.Interfaces.Models;
using FunFair.Test.Common;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Credfeto.Keys.DataStore.FileSystem.Tests;

public sealed class FileSystemKeyDataStoreHostMatchTests : LoggingFolderCleanupTestBase
{
    private const string USER = "mark";

    public FileSystemKeyDataStoreHostMatchTests(ITestOutputHelper output)
        : base(output) { }

    [Theory]
    [InlineData("proxy-01.lan", "proxy-01")]
    [InlineData("proxy-01.lan", "proxy-01.dmz.lan")]
    [InlineData("proxy-01.lan", "PROXY-01.LAN")]
    [InlineData("proxy-01.lan", "Proxy-01.lan")]
    [InlineData("proxy-01.lan", "proxy-01.lan.")]
    [InlineData("proxy-01.dmz.lan", "proxy-01.lan")]
    [InlineData("proxy-01.dmz.lan", "proxy-01")]
    [InlineData("proxy-01", "proxy-01.lan")]
    public async Task KeysAreOnlyReturnedForTheExactHostNameAsync(string storedHost, string requestedHost)
    {
        ISshKeyDataStore store = this.CreateStore();

        await AddKeyAsync(store: store, host: storedHost, cancellationToken: this.CancellationToken());

        IReadOnlyList<SshPublicKey> other = await store.GetKeysAsync(
            host: requestedHost,
            username: USER,
            cancellationToken: this.CancellationToken()
        );
        Assert.Empty(other);

        IReadOnlyList<SshPublicKey> exact = await store.GetKeysAsync(
            host: storedHost,
            username: USER,
            cancellationToken: this.CancellationToken()
        );
        Assert.Single(exact);
    }

    private ISshKeyDataStore CreateStore()
    {
        string basePath = this.CreateFolderInTempFolder(Guid.NewGuid().ToString());
        IOptions<FileSystemKeyStoreOptions> options = Options.Create(
            new FileSystemKeyStoreOptions { BasePath = basePath }
        );

        return new FileSystemKeyDataStore(
            options: options,
            timeProvider: new FakeTimeProvider(),
            logger: this.GetTypedLogger<FileSystemKeyDataStore>()
        );
    }

    private static async ValueTask AddKeyAsync(
        ISshKeyDataStore store,
        string host,
        System.Threading.CancellationToken cancellationToken
    )
    {
        _ = await store.AddKeyAsync(
            host: host,
            username: USER,
            keyType: "ssh-ed25519",
            keyData: "AAAA",
            comment: "test",
            cancellationToken: cancellationToken
        );
    }
}
