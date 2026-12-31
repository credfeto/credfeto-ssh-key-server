using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Credfeto.Keys.Crypto;
using Credfeto.Keys.DataStore.Interfaces;
using Credfeto.Keys.Services.Config;
using FunFair.Test.Common;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Xunit;

namespace Credfeto.Keys.Services.Tests;

public sealed class KeyTypeOptionsTests : TestBase
{
    [Fact]
    public void UnsetAllowsEverySupportedTypeInDefaultOrder()
    {
        IReadOnlyList<string> allowed = KeyManagementService.ResolveAllowedKeyTypes(new KeyTypeOptions());

        Assert.Equal(
            expected:
            [
                "ssh-mldsa87-p384",
                "ssh-mldsa44-ed25519",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
                "ssh-ed25519",
                "sk-ssh-ed25519@openssh.com",
            ],
            actual: allowed
        );
    }

    [Fact]
    public void EmptyListAllowsEverySupportedType()
    {
        IReadOnlyList<string> allowed = KeyManagementService.ResolveAllowedKeyTypes(
            new KeyTypeOptions { Allowed = [] }
        );

        Assert.Equal(expected: SshKeyTypes.Supported, actual: allowed);
    }

    [Fact]
    public void ConfiguredListIsUsedAsGivenWithoutDuplicates()
    {
        IReadOnlyList<string> allowed = KeyManagementService.ResolveAllowedKeyTypes(
            new KeyTypeOptions { Allowed = ["ssh-mldsa44-ed25519", "ssh-ed25519", "ssh-mldsa44-ed25519"] }
        );

        Assert.Equal(expected: ["ssh-mldsa44-ed25519", "ssh-ed25519"], actual: allowed);
    }

    [Fact]
    public async Task AddOfATypeLeftOutOfTheConfiguredListIsRefusedAsync()
    {
        ISshKeyDataStore store = GetSubstitute<ISshKeyDataStore>();
        KeyManagementService service = new(
            store: store,
            challengeService: GetSubstitute<IChallengeService>(),
            timeProvider: new FakeTimeProvider(),
            keyTypeOptions: Options.Create(new KeyTypeOptions { Allowed = ["ssh-mldsa44-ed25519"] }),
            logger: this.GetTypedLogger<KeyManagementService>()
        );

        AdminKeyResult result = await service.AdminAddKeyAsync(
            host: "server1.example.com",
            user: "mark",
            keyLine: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl mark@laptop",
            cancellationToken: this.CancellationToken()
        );

        Assert.Equal(expected: KeyManagementStatus.UnsupportedKeyType, actual: result.Status);
        Assert.Equal(expected: ["ssh-mldsa44-ed25519"], actual: service.AllowedKeyTypes);
        Assert.Empty(store.ReceivedCalls());
    }

    [Fact]
    public void UnsupportedConfiguredTypeIsRefused()
    {
        ArgumentException exception = Assert.Throws<ArgumentException>(() =>
            KeyManagementService.ResolveAllowedKeyTypes(new KeyTypeOptions { Allowed = ["ssh-ed25519", "ssh-rsa"] })
        );

        Assert.Contains(
            expectedSubstring: "ssh-rsa",
            actualString: exception.Message,
            comparisonType: StringComparison.Ordinal
        );
    }
}
