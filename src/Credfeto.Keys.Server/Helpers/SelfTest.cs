using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Credfeto.Keys.Services;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace Credfeto.Keys.Server.Helpers;

public static class SelfTest
{
    private const string SELF_TEST_SWITCH = "--self-test";

    public static bool IsSelfTest(IReadOnlyList<string> args)
    {
        return args.Any(static arg => StringComparer.Ordinal.Equals(x: arg, y: SELF_TEST_SWITCH));
    }

    public static ValueTask<int> RunAsync()
    {
        return RunAsync(BuildPlaceholderConfiguration());
    }

    public static async ValueTask<int> RunAsync(IEnumerable<KeyValuePair<string, string?>> configurationOverrides)
    {
        try
        {
            ExerciseGlobalisation();
            ExerciseCryptography();

            await using (
                WebApplication app = ServerStartup.CreateApp(args: [], configurationOverrides: configurationOverrides)
            )
            {
                ExerciseServices(app.Services);
            }

            Console.WriteLine("Self-test passed");

            return 0;
        }
        catch (Exception exception)
        {
            Console.WriteLine("Self-test failed:");
            Console.WriteLine(exception.Message);
            Console.WriteLine(exception.StackTrace);

            return 1;
        }
    }

    // The self-test runs during docker build, where no real secrets are available.
    private static IEnumerable<KeyValuePair<string, string?>> BuildPlaceholderConfiguration()
    {
        return [new(key: "Challenge:HmacSecret", value: Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)))];
    }

    private static void ExerciseGlobalisation()
    {
        // The server runs with InvariantGlobalization, so only the invariant culture is available.
        _ = DateTimeOffset.UnixEpoch.ToString(format: "D", formatProvider: CultureInfo.InvariantCulture);
    }

    private static void ExerciseCryptography()
    {
        _ = SHA256.HashData(Encoding.UTF8.GetBytes(SELF_TEST_SWITCH));

        // ML-DSA hybrid keys are verified with the platform ML-DSA implementation
        // (OpenSSL 3.5 or later); fail the image build if the base image cannot provide it.
        if (!MLDsa.IsSupported)
        {
            throw new PlatformNotSupportedException("ML-DSA is not available on this platform");
        }

        // ssh-mldsa87-p384 needs ML-DSA-87 and ssh-mldsa44-ed25519 needs ML-DSA-44.
        ExerciseMlDsa(MLDsaAlgorithm.MLDsa87);
        ExerciseMlDsa(MLDsaAlgorithm.MLDsa44);
    }

    private static void ExerciseMlDsa(MLDsaAlgorithm algorithm)
    {
        using MLDsa key = MLDsa.GenerateKey(algorithm);
        byte[] data = Encoding.UTF8.GetBytes(SELF_TEST_SWITCH);
        byte[] signature = key.SignData(data);

        if (!key.VerifyData(data: data, signature: signature))
        {
            throw new CryptographicException($"{algorithm.Name} self-test signature did not verify");
        }
    }

    private static void ExerciseServices(IServiceProvider services)
    {
        IChallengeService challengeService = services.GetRequiredService<IChallengeService>();

        _ = challengeService.GenerateAddChallenge(host: "self-test.example.com", user: "self-test");
    }
}
