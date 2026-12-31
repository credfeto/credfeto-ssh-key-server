using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Credfeto.Keys.DataStore.Interfaces;
using Credfeto.Keys.DataStore.Interfaces.Models;
using Credfeto.Keys.Services.Config;
using FunFair.Test.Common;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using NSubstitute.Extensions;
using Xunit;

namespace Credfeto.Keys.Services.Tests;

public sealed class KeyManagementServiceHostLookupTests : LoggingTestBase
{
    private const string USER = "mark";

    private readonly IKeyManagementService _keyManagementService;
    private readonly ISshKeyDataStore _store;

    public KeyManagementServiceHostLookupTests(ITestOutputHelper output)
        : base(output)
    {
        this._store = GetSubstitute<ISshKeyDataStore>();
        this._store.ReturnsForAll(_ => ValueTask.FromResult<IReadOnlyList<SshPublicKey>>([]));

        this._keyManagementService = new KeyManagementService(
            store: this._store,
            challengeService: GetSubstitute<IChallengeService>(),
            timeProvider: new FakeTimeProvider(),
            keyTypeOptions: Options.Create(new KeyTypeOptions()),
            logger: this.GetTypedLogger<KeyManagementService>()
        );
    }

    [Theory]
    [InlineData("")]
    [InlineData("../x")]
    [InlineData("..")]
    [InlineData("a/b")]
    [InlineData("proxy-01.lan/../dns-01.lan")]
    [InlineData("host name")]
    [InlineData("host_name.lan")]
    [InlineData(".lan")]
    [InlineData("proxy-01.lan.")]
    [InlineData("-proxy.lan")]
    [InlineData("proxy-.lan")]
    [InlineData("proxy..lan")]
    public async Task InvalidHostNamesAreRejectedWithoutReadingTheStoreAsync(string host)
    {
        KeyListResult result = await this._keyManagementService.GetKeysAsync(
            host: host,
            user: USER,
            cancellationToken: this.CancellationToken()
        );

        Assert.Equal(expected: KeyManagementStatus.InvalidRequest, actual: result.Status);
        await this
            ._store.DidNotReceive()
            .GetKeysAsync(
                host: Arg.Any<string>(),
                username: Arg.Any<string>(),
                cancellationToken: Arg.Any<CancellationToken>()
            );
    }

    [Theory]
    [InlineData("proxy-01")]
    [InlineData("proxy-01.lan")]
    [InlineData("proxy-01.dmz.lan")]
    [InlineData("PROXY-01.LAN")]
    public async Task ValidHostNamesAreLookedUpExactlyAsGivenAsync(string host)
    {
        KeyListResult result = await this._keyManagementService.GetKeysAsync(
            host: host,
            user: USER,
            cancellationToken: this.CancellationToken()
        );

        Assert.Equal(expected: KeyManagementStatus.Success, actual: result.Status);
        await this
            ._store.Received(1)
            .GetKeysAsync(host: host, username: USER, cancellationToken: Arg.Any<CancellationToken>());
        await this
            ._store.Received(1)
            .GetKeysAsync(
                host: Arg.Any<string>(),
                username: Arg.Any<string>(),
                cancellationToken: Arg.Any<CancellationToken>()
            );
    }
}
