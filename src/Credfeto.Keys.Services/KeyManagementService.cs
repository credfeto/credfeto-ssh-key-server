using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Credfeto.Keys.Crypto;
using Credfeto.Keys.DataStore.Interfaces;
using Credfeto.Keys.DataStore.Interfaces.Models;
using Credfeto.Keys.Services.Config;
using Credfeto.Keys.Services.LoggingExtensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Credfeto.Keys.Services;

public sealed partial class KeyManagementService : IKeyManagementService
{
    private const string FINGERPRINT_PREFIX = "SHA256:";
    private const string INVALID_FINGERPRINT = "(invalid-key-data)";

    private readonly IChallengeService _challengeService;
    private readonly ILogger<KeyManagementService> _logger;
    private readonly ISshKeyDataStore _store;
    private readonly TimeProvider _timeProvider;

    public KeyManagementService(
        ISshKeyDataStore store,
        IChallengeService challengeService,
        TimeProvider timeProvider,
        IOptions<KeyTypeOptions> keyTypeOptions,
        ILogger<KeyManagementService> logger
    )
    {
        this.AllowedKeyTypes = ResolveAllowedKeyTypes(keyTypeOptions.Value);
        this._store = store;
        this._challengeService = challengeService;
        this._timeProvider = timeProvider;
        this._logger = logger;
    }

    public IReadOnlyList<string> AllowedKeyTypes { get; }

    public static IReadOnlyList<string> ResolveAllowedKeyTypes(KeyTypeOptions options)
    {
        if (options.Allowed is null || options.Allowed.Length == 0)
        {
            return SshKeyTypes.Supported;
        }

        string[] unsupported = [.. options.Allowed.Where(keyType => !SshKeyTypes.IsSupported(keyType))];

        if (unsupported.Length != 0)
        {
            throw new ArgumentException(
                message: $"KeyTypes:Allowed lists unsupported key types: {string.Join(separator: ", ", value: unsupported)}",
                paramName: nameof(options)
            );
        }

        return [.. options.Allowed.Distinct(StringComparer.Ordinal)];
    }

    public async ValueTask<KeyListResult> GetKeysAsync(string host, string user, CancellationToken cancellationToken)
    {
        if (!IsValidHostAndUser(host: host, user: user))
        {
            return KeyListResult.InvalidRequest;
        }

        IReadOnlyList<SshPublicKey> keys = await this._store.GetKeysAsync(
            host: host,
            username: user,
            cancellationToken: cancellationToken
        );

        return KeyListResult.Success(BuildAuthorizedKeys(keys));
    }

    public KeyChallengeResult GenerateAddChallenge(string host, string user)
    {
        if (!IsValidHostAndUser(host: host, user: user))
        {
            return KeyChallengeResult.InvalidRequest;
        }

        string token = this._challengeService.GenerateAddChallenge(host: host, user: user);

        return KeyChallengeResult.Success(this.CreateChallenge(token));
    }

    public async ValueTask<AddKeyResult> AddKeyAsync(
        string host,
        string user,
        string key,
        string challenge,
        string signature,
        CancellationToken cancellationToken
    )
    {
        if (!IsValidHostAndUser(host: host, user: user))
        {
            return AddKeyResult.Failed(KeyManagementStatus.InvalidRequest);
        }

        ChallengeVerificationResult challengeResult = this._challengeService.VerifyAddChallenge(
            host: host,
            user: user,
            token: challenge
        );

        if (challengeResult != ChallengeVerificationResult.Valid)
        {
            this._logger.ChallengeInvalid(host: host, user: user, operation: "add", result: challengeResult);

            return AddKeyResult.Failed(KeyManagementStatus.InvalidChallenge);
        }

        KeyManagementStatus parseStatus = this.ParseKeyLine(
            keyLine: key.Trim(),
            requireAllowedType: true,
            keyType: out string keyType,
            keyData: out string keyData,
            comment: out string comment
        );

        if (parseStatus != KeyManagementStatus.Success)
        {
            return AddKeyResult.Failed(parseStatus);
        }

        if (
            !this.IsValidSignature(
                host: host,
                user: user,
                keyId: null,
                operation: "add",
                signature: signature,
                challenge: challenge,
                keyType: keyType,
                keyData: keyData
            )
        )
        {
            return AddKeyResult.Failed(KeyManagementStatus.InvalidSignature);
        }

        SshPublicKey added = await this._store.AddKeyAsync(
            host: host,
            username: user,
            keyType: keyType,
            keyData: keyData,
            comment: comment,
            cancellationToken: cancellationToken
        );

        return AddKeyResult.Created(added.KeyId);
    }

    public async ValueTask<KeyChallengeResult> GenerateDeleteChallengeAsync(
        string host,
        string user,
        Guid keyId,
        CancellationToken cancellationToken
    )
    {
        if (!IsValidHostAndUser(host: host, user: user))
        {
            return KeyChallengeResult.InvalidRequest;
        }

        SshPublicKey? key = await this._store.GetKeyByIdAsync(
            host: host,
            username: user,
            keyId: keyId,
            cancellationToken: cancellationToken
        );

        if (key is null)
        {
            return KeyChallengeResult.NotFound;
        }

        string token = this._challengeService.GenerateDeleteChallenge(host: host, user: user, keyId: keyId);

        return KeyChallengeResult.Success(this.CreateChallenge(token));
    }

    public async ValueTask<KeyManagementStatus> DeleteKeyAsync(
        string host,
        string user,
        Guid keyId,
        string challenge,
        string signature,
        CancellationToken cancellationToken
    )
    {
        if (!IsValidHostAndUser(host: host, user: user))
        {
            return KeyManagementStatus.InvalidRequest;
        }

        ChallengeVerificationResult challengeResult = this._challengeService.VerifyDeleteChallenge(
            host: host,
            user: user,
            keyId: keyId,
            token: challenge
        );

        if (challengeResult != ChallengeVerificationResult.Valid)
        {
            this._logger.ChallengeInvalid(host: host, user: user, operation: "del", result: challengeResult);

            return KeyManagementStatus.InvalidChallenge;
        }

        SshPublicKey? key = await this._store.GetKeyByIdAsync(
            host: host,
            username: user,
            keyId: keyId,
            cancellationToken: cancellationToken
        );

        if (key is null)
        {
            return KeyManagementStatus.NotFound;
        }

        if (
            !this.IsValidSignature(
                host: host,
                user: user,
                keyId: keyId.ToString("D"),
                operation: "del",
                signature: signature,
                challenge: challenge,
                keyType: key.KeyType,
                keyData: key.KeyData
            )
        )
        {
            return KeyManagementStatus.InvalidSignature;
        }

        bool removed = await this._store.RemoveKeyAsync(
            host: host,
            username: user,
            keyId: keyId,
            cancellationToken: cancellationToken
        );

        return removed ? KeyManagementStatus.Success : KeyManagementStatus.NotFound;
    }

    public async ValueTask<AdminKeyResult> AdminListKeysAsync(
        string host,
        string user,
        CancellationToken cancellationToken
    )
    {
        if (!IsValidHostAndUser(host: host, user: user))
        {
            return AdminKeyResult.Failed(KeyManagementStatus.InvalidRequest);
        }

        IReadOnlyList<SshPublicKey> keys = await this._store.GetKeysAsync(
            host: host,
            username: user,
            cancellationToken: cancellationToken
        );

        return AdminKeyResult.Completed(status: KeyManagementStatus.Success, keys: [.. keys.Select(ToAdminKeyEntry)]);
    }

    public async ValueTask<AdminKeyResult> AdminAddKeyAsync(
        string host,
        string user,
        string keyLine,
        CancellationToken cancellationToken
    )
    {
        if (!IsValidHostAndUser(host: host, user: user))
        {
            return AdminKeyResult.Failed(KeyManagementStatus.InvalidRequest);
        }

        KeyManagementStatus parseStatus = this.ParseKeyLine(
            keyLine: keyLine.Trim(),
            requireAllowedType: true,
            keyType: out string keyType,
            keyData: out string keyData,
            comment: out string comment
        );

        if (parseStatus != KeyManagementStatus.Success)
        {
            return AdminKeyResult.Failed(parseStatus);
        }

        IReadOnlyList<SshPublicKey> keys = await this._store.GetKeysAsync(
            host: host,
            username: user,
            cancellationToken: cancellationToken
        );

        SshPublicKey? existing = keys.FirstOrDefault(key => IsSameKey(key: key, keyType: keyType, keyData: keyData));

        if (existing is not null)
        {
            return AdminKeyResult.Completed(
                status: KeyManagementStatus.AlreadyExists,
                keys: [ToAdminKeyEntry(existing)]
            );
        }

        SshPublicKey added = await this._store.AddKeyAsync(
            host: host,
            username: user,
            keyType: keyType,
            keyData: keyData,
            comment: comment,
            cancellationToken: cancellationToken
        );

        return AdminKeyResult.Completed(status: KeyManagementStatus.Success, keys: [ToAdminKeyEntry(added)]);
    }

    public ValueTask<AdminKeyResult> AdminDeleteKeyAsync(
        string host,
        string user,
        string keyLine,
        CancellationToken cancellationToken
    )
    {
        if (!IsValidHostAndUser(host: host, user: user))
        {
            return ValueTask.FromResult(AdminKeyResult.Failed(KeyManagementStatus.InvalidRequest));
        }

        KeyManagementStatus parseStatus = this.ParseKeyLine(
            keyLine: keyLine.Trim(),
            requireAllowedType: false,
            keyType: out string keyType,
            keyData: out string keyData,
            comment: out _
        );

        if (parseStatus != KeyManagementStatus.Success)
        {
            return ValueTask.FromResult(AdminKeyResult.Failed(parseStatus));
        }

        return this.RemoveMatchingKeysAsync(
            host: host,
            user: user,
            isMatch: key => IsSameKey(key: key, keyType: keyType, keyData: keyData),
            cancellationToken: cancellationToken
        );
    }

    public ValueTask<AdminKeyResult> AdminDeleteKeyByFingerprintAsync(
        string host,
        string user,
        string fingerprint,
        CancellationToken cancellationToken
    )
    {
        if (!IsValidHostAndUser(host: host, user: user))
        {
            return ValueTask.FromResult(AdminKeyResult.Failed(KeyManagementStatus.InvalidRequest));
        }

        string wanted = fingerprint.Trim();

        if (!wanted.StartsWith(value: FINGERPRINT_PREFIX, comparisonType: StringComparison.Ordinal))
        {
            return ValueTask.FromResult(AdminKeyResult.Failed(KeyManagementStatus.InvalidKey));
        }

        return this.RemoveMatchingKeysAsync(
            host: host,
            user: user,
            isMatch: key => StringComparer.Ordinal.Equals(x: GetFingerprint(key.KeyData), y: wanted),
            cancellationToken: cancellationToken
        );
    }

    private async ValueTask<AdminKeyResult> RemoveMatchingKeysAsync(
        string host,
        string user,
        Func<SshPublicKey, bool> isMatch,
        CancellationToken cancellationToken
    )
    {
        IReadOnlyList<SshPublicKey> keys = await this._store.GetKeysAsync(
            host: host,
            username: user,
            cancellationToken: cancellationToken
        );

        List<AdminKeyEntry> removed = [];

        foreach (SshPublicKey key in keys.Where(isMatch))
        {
            bool wasRemoved = await this._store.RemoveKeyAsync(
                host: host,
                username: user,
                keyId: key.KeyId,
                cancellationToken: cancellationToken
            );

            if (wasRemoved)
            {
                removed.Add(ToAdminKeyEntry(key));
            }
        }

        return removed.Count == 0
            ? AdminKeyResult.Failed(KeyManagementStatus.NotFound)
            : AdminKeyResult.Completed(status: KeyManagementStatus.Success, keys: removed);
    }

    private static bool IsSameKey(SshPublicKey key, string keyType, string keyData)
    {
        return StringComparer.Ordinal.Equals(x: key.KeyType, y: keyType)
            && StringComparer.Ordinal.Equals(x: key.KeyData, y: keyData);
    }

    private static AdminKeyEntry ToAdminKeyEntry(SshPublicKey key)
    {
        return new(
            KeyId: key.KeyId,
            Fingerprint: GetFingerprint(key.KeyData),
            KeyType: key.KeyType,
            KeyData: key.KeyData,
            Comment: key.Comment
        );
    }

    private static string GetFingerprint(string keyData)
    {
        return SshKeyFingerprint.TryCompute(keyData: keyData, out string? fingerprint)
            ? fingerprint
            : INVALID_FINGERPRINT;
    }

    private bool IsValidSignature(
        string host,
        string user,
        string? keyId,
        string operation,
        string signature,
        string challenge,
        string keyType,
        string keyData
    )
    {
        SshSigVerificationResult sigResult = SshSigVerifier.Verify(
            sshSigPem: signature,
            challenge: challenge,
            expectedKeyType: keyType,
            expectedKeyDataBase64: keyData,
            expectedNamespace: this._challengeService.SshNamespace
        );

        if (sigResult == SshSigVerificationResult.Valid)
        {
            return true;
        }

        this._logger.SshSignatureInvalid(host: host, user: user, keyId: keyId, operation: operation, result: sigResult);

        return false;
    }

    private KeyChallenge CreateChallenge(string token)
    {
        return new(
            Token: token,
            Namespace: this._challengeService.SshNamespace,
            ValidUntil: this._timeProvider.GetUtcNow().Add(this._challengeService.Ttl)
        );
    }

    private static string BuildAuthorizedKeys(IReadOnlyList<SshPublicKey> keys)
    {
        if (keys.Count == 0)
        {
            return string.Empty;
        }

        StringBuilder sb = new();

        foreach (SshPublicKey key in keys)
        {
            sb.Append(key.KeyType).Append(' ').Append(key.KeyData);

            if (!string.IsNullOrEmpty(key.Comment))
            {
                sb.Append(' ').Append(key.Comment);
            }

            sb.Append('\n');
        }

        return sb.ToString();
    }

    private KeyManagementStatus ParseKeyLine(
        string keyLine,
        bool requireAllowedType,
        out string keyType,
        out string keyData,
        out string comment
    )
    {
        keyType = string.Empty;
        keyData = string.Empty;
        comment = string.Empty;

        if (string.IsNullOrWhiteSpace(keyLine))
        {
            return KeyManagementStatus.InvalidKey;
        }

        string[] parts = keyLine.Split(separator: ' ', count: 3, options: StringSplitOptions.RemoveEmptyEntries);

        if (parts.Length < 2)
        {
            return KeyManagementStatus.InvalidKey;
        }

        string type = parts[0];
        string data = parts[1];

        if (!Base64KeyData.IsStrictBase64(data))
        {
            return KeyManagementStatus.InvalidKey;
        }

        if (requireAllowedType && !this.IsAllowedKeyType(type))
        {
            return KeyManagementStatus.UnsupportedKeyType;
        }

        keyType = type;
        keyData = data;
        comment = parts.Length > 2 ? parts[2] : string.Empty;

        return KeyManagementStatus.Success;
    }

    private bool IsAllowedKeyType(string keyType)
    {
        return this.AllowedKeyTypes.Contains(value: keyType, comparer: StringComparer.Ordinal);
    }

    private static bool IsValidHostAndUser(string host, string user)
    {
        return IsValidHost(host) && IsValidUsername(user);
    }

    private static bool IsValidHost(string host)
    {
        if (string.IsNullOrEmpty(host) || host.Length > 253)
        {
            return false;
        }

        return HostRegex().IsMatch(host);
    }

    private static bool IsValidUsername(string username)
    {
        if (string.IsNullOrEmpty(username) || username.Length > 32)
        {
            return false;
        }

        return UsernameRegex().IsMatch(username);
    }

    [GeneratedRegex(
        pattern: @"^[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*$",
        options: RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture | RegexOptions.NonBacktracking
    )]
    private static partial Regex HostRegex();

    [GeneratedRegex(
        pattern: @"^[A-Za-z0-9_\-]{1,32}$",
        options: RegexOptions.CultureInvariant | RegexOptions.NonBacktracking
    )]
    private static partial Regex UsernameRegex();
}
