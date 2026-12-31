using System;
using System.Collections.Generic;
using System.Linq;

namespace Credfeto.Keys.Crypto;

public static class SshKeyTypes
{
    public const string MlDsa87P384 = "ssh-mldsa87-p384";
    public const string MlDsa44Ed25519 = "ssh-mldsa44-ed25519";
    public const string EcdsaNistP384 = "ecdsa-sha2-nistp384";
    public const string EcdsaNistP521 = "ecdsa-sha2-nistp521";
    public const string Ed25519 = "ssh-ed25519";
    public const string SkEd25519 = "sk-ssh-ed25519@openssh.com";

    // Every type SshSigVerifier can verify, in the default order of preference: the
    // post-quantum hybrids first (the stronger ML-DSA-87 / P-384 one ahead of ML-DSA-44 / Ed25519), then the larger NIST curves, then Ed25519 for devices
    // that cannot do anything newer.
    public static IReadOnlyList<string> Supported { get; } =
    [MlDsa87P384, MlDsa44Ed25519, EcdsaNistP384, EcdsaNistP521, Ed25519, SkEd25519];

    public static bool IsSupported(string keyType)
    {
        return Supported.Contains(value: keyType, comparer: StringComparer.Ordinal);
    }
}
