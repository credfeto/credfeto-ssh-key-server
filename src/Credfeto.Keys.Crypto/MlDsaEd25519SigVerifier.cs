using System;
using System.Security.Cryptography;
using System.Text;

namespace Credfeto.Keys.Crypto;

// ssh-mldsa44-ed25519 (draft-miller-sshm-mldsa44-ed25519-composite-sigs, as built in OpenSSH 10.6):
// the public key is the ML-DSA-44 public key (1312 bytes) followed by the Ed25519 public key
// (32 bytes); the signature is the ML-DSA-44 signature (2420 bytes) followed by the Ed25519
// signature (64 bytes). Both halves sign the same composite message: the fixed prefix, then
// the label, then a zero context length byte, then the SHA-512 hash of the signed data. The
// ML-DSA half also takes the label as its context string. Both halves must verify.
internal static class MlDsaEd25519SigVerifier
{
    private const int ML_DSA_44_PUBLIC_KEY_LENGTH = 1312;
    private const int ML_DSA_44_SIGNATURE_LENGTH = 2420;

    private static readonly byte[] CompositePrefix = Encoding.ASCII.GetBytes("CompositeAlgorithmSignatures2025");
    private static readonly byte[] CompositeLabel = Encoding.ASCII.GetBytes("COMPSIG-MLDSA44-Ed25519-SHA512");

    public static SshSigVerificationResult Verify(byte[] keyBytes, byte[] innerSigBytes, byte[] sighashbuf)
    {
        if (keyBytes.Length != ML_DSA_44_PUBLIC_KEY_LENGTH + Ed25519Verifier.PUBLIC_KEY_LENGTH)
        {
            return SshSigVerificationResult.InvalidFormat;
        }

        int pos = 0;
        ReadOnlySpan<byte> sigSpan = innerSigBytes;
        string sigType = SshWireReader.ReadUtf8String(sigSpan, ref pos);

        if (!StringComparer.Ordinal.Equals(x: sigType, y: SshKeyTypes.MlDsa44Ed25519))
        {
            return SshSigVerificationResult.InvalidFormat;
        }

        byte[] rawSig = SshWireReader.ReadStringBytes(sigSpan, ref pos);

        if (rawSig.Length != ML_DSA_44_SIGNATURE_LENGTH + Ed25519Verifier.SIGNATURE_LENGTH)
        {
            return SshSigVerificationResult.InvalidFormat;
        }

        if (!MLDsa.IsSupported)
        {
            return SshSigVerificationResult.UnsupportedKeyType;
        }

        byte[] mPrime = BuildMPrime(sighashbuf);

        bool mlDsaValid = VerifyMlDsa(
            publicKey: keyBytes.AsSpan(start: 0, length: ML_DSA_44_PUBLIC_KEY_LENGTH),
            message: mPrime,
            signature: rawSig.AsSpan(start: 0, length: ML_DSA_44_SIGNATURE_LENGTH)
        );

        bool ed25519Valid = Ed25519Verifier.Verify(
            publicKey: keyBytes.AsSpan(start: ML_DSA_44_PUBLIC_KEY_LENGTH),
            message: mPrime,
            signature: rawSig.AsSpan(start: ML_DSA_44_SIGNATURE_LENGTH)
        );

        return mlDsaValid && ed25519Valid ? SshSigVerificationResult.Valid : SshSigVerificationResult.InvalidSignature;
    }

    private static bool VerifyMlDsa(in ReadOnlySpan<byte> publicKey, byte[] message, in ReadOnlySpan<byte> signature)
    {
        try
        {
            using MLDsa key = MLDsa.ImportMLDsaPublicKey(algorithm: MLDsaAlgorithm.MLDsa44, source: publicKey);

            return key.VerifyData(data: message, signature: signature, context: CompositeLabel);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static byte[] BuildMPrime(byte[] message)
    {
        byte[] hash = SHA512.HashData(message);
        byte[] mPrime = new byte[CompositePrefix.Length + CompositeLabel.Length + 1 + hash.Length];

        CompositePrefix.CopyTo(mPrime, 0);
        CompositeLabel.CopyTo(mPrime, CompositePrefix.Length);

        // uint8 context length: OpenSSH signs with an empty context.
        mPrime[CompositePrefix.Length + CompositeLabel.Length] = 0;
        hash.CopyTo(mPrime, CompositePrefix.Length + CompositeLabel.Length + 1);

        return mPrime;
    }
}
