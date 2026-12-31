using System;
using System.Security.Cryptography;
using System.Text;

namespace Credfeto.Keys.Crypto;

// ssh-mldsa87-p384 (as built in OpenSSH 10.7, ssh-mldsa-ecdsa.c): the public key is the
// ML-DSA-87 public key (2592 bytes) followed by string(Q), the uncompressed P-384 point; the
// signature is the ML-DSA-87 signature (4627 bytes) followed by mpint r and mpint s. Both halves
// sign the same composite message: the fixed prefix, then the label, then a zero context length
// byte, then the SHA-512 hash of the signed data. The ML-DSA half also takes the label as its
// context string, and the ECDSA half hashes the composite message with SHA-384. Both halves
// must verify.
internal static class MlDsaP384SigVerifier
{
    private const int ML_DSA_87_PUBLIC_KEY_LENGTH = 2592;
    private const int ML_DSA_87_SIGNATURE_LENGTH = 4627;
    private const int P384_FIELD_LENGTH = 48;
    private const int P384_COORDINATES_LENGTH = 2 * P384_FIELD_LENGTH;
    private const int P384_POINT_LENGTH = 1 + P384_COORDINATES_LENGTH;

    private static readonly byte[] CompositePrefix = Encoding.ASCII.GetBytes("CompositeAlgorithmSignatures2025");
    private static readonly byte[] CompositeLabel = Encoding.ASCII.GetBytes("COMPSIG-MLDSA87-ECDSA-P384-SHA512");

    public static SshSigVerificationResult Verify(byte[] keyBytes, byte[] innerSigBytes, byte[] sighashbuf)
    {
        if (!TryReadPoint(keyBytes: keyBytes, out byte[]? point))
        {
            return SshSigVerificationResult.InvalidFormat;
        }

        if (!TryReadSignature(innerSigBytes: innerSigBytes, out byte[]? mlDsaSignature, out byte[]? ecdsaSignature))
        {
            return SshSigVerificationResult.InvalidFormat;
        }

        if (!MLDsa.IsSupported)
        {
            return SshSigVerificationResult.UnsupportedKeyType;
        }

        byte[] mPrime = BuildMPrime(sighashbuf);
        ReadOnlySpan<byte> mlDsaPublicKey = keyBytes.AsSpan(start: 0, length: ML_DSA_87_PUBLIC_KEY_LENGTH);

        bool mlDsaValid = VerifyMlDsa(publicKey: mlDsaPublicKey, message: mPrime, signature: mlDsaSignature);

        bool ecdsaValid = VerifyEcdsa(point: point, message: mPrime, signature: ecdsaSignature);

        return mlDsaValid && ecdsaValid ? SshSigVerificationResult.Valid : SshSigVerificationResult.InvalidSignature;
    }

    private static bool TryReadPoint(
        byte[] keyBytes,
        [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out byte[]? point
    )
    {
        point = null;

        if (keyBytes.Length != ML_DSA_87_PUBLIC_KEY_LENGTH + 4 + P384_POINT_LENGTH)
        {
            return false;
        }

        int pos = ML_DSA_87_PUBLIC_KEY_LENGTH;
        byte[] q = SshWireReader.ReadStringBytes(keyBytes, ref pos);

        if (q.Length != P384_POINT_LENGTH || q[0] != 0x04)
        {
            return false;
        }

        point = q;

        return true;
    }

    private static bool TryReadSignature(
        byte[] innerSigBytes,
        [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out byte[]? mlDsaSignature,
        [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out byte[]? ecdsaSignature
    )
    {
        mlDsaSignature = null;
        ecdsaSignature = null;

        int pos = 0;
        ReadOnlySpan<byte> sigSpan = innerSigBytes;
        string sigType = SshWireReader.ReadUtf8String(sigSpan, ref pos);

        if (!StringComparer.Ordinal.Equals(x: sigType, y: SshKeyTypes.MlDsa87P384))
        {
            return false;
        }

        byte[] rawSig = SshWireReader.ReadStringBytes(sigSpan, ref pos);

        if (rawSig.Length <= ML_DSA_87_SIGNATURE_LENGTH)
        {
            return false;
        }

        int blobPos = ML_DSA_87_SIGNATURE_LENGTH;
        byte[] r = SshWireReader.ReadStringBytes(rawSig, ref blobPos);
        byte[] s = SshWireReader.ReadStringBytes(rawSig, ref blobPos);

        if (blobPos != rawSig.Length)
        {
            return false;
        }

        byte[] fixedSignature = new byte[P384_COORDINATES_LENGTH];
        Span<byte> rDestination = fixedSignature.AsSpan(start: 0, length: P384_FIELD_LENGTH);
        Span<byte> sDestination = fixedSignature.AsSpan(start: P384_FIELD_LENGTH, length: P384_FIELD_LENGTH);

        bool rWritten = EcdsaSigVerifier.TryWriteFixed(mpint: r, destination: rDestination);
        bool sWritten = EcdsaSigVerifier.TryWriteFixed(mpint: s, destination: sDestination);

        if (!rWritten || !sWritten)
        {
            return false;
        }

        mlDsaSignature = rawSig.AsSpan(start: 0, length: ML_DSA_87_SIGNATURE_LENGTH).ToArray();
        ecdsaSignature = fixedSignature;

        return true;
    }

    private static bool VerifyMlDsa(in ReadOnlySpan<byte> publicKey, byte[] message, byte[] signature)
    {
        try
        {
            using MLDsa key = MLDsa.ImportMLDsaPublicKey(algorithm: MLDsaAlgorithm.MLDsa87, source: publicKey);

            return key.VerifyData(data: message, signature: signature, context: CompositeLabel);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool VerifyEcdsa(byte[] point, byte[] message, byte[] signature)
    {
        ECParameters parameters = new()
        {
            Curve = ECCurve.NamedCurves.nistP384,
            Q = new ECPoint
            {
                X = point.AsSpan(start: 1, length: P384_FIELD_LENGTH).ToArray(),
                Y = point.AsSpan(start: 1 + P384_FIELD_LENGTH, length: P384_FIELD_LENGTH).ToArray(),
            },
        };

        try
        {
            using ECDsa ecdsa = ECDsa.Create(parameters);

            return ecdsa.VerifyData(
                data: message,
                signature: signature,
                hashAlgorithm: HashAlgorithmName.SHA384,
                signatureFormat: DSASignatureFormat.IeeeP1363FixedFieldConcatenation
            );
        }
        catch (CryptographicException)
        {
            // The point is not on the curve.
            return false;
        }
    }

    private static byte[] BuildMPrime(byte[] message)
    {
        byte[] hash = SHA512.HashData(message);
        int contextLengthOffset = CompositePrefix.Length + CompositeLabel.Length;
        int hashOffset = contextLengthOffset + 1;
        byte[] mPrime = new byte[hashOffset + hash.Length];

        CompositePrefix.CopyTo(mPrime, 0);
        CompositeLabel.CopyTo(mPrime, CompositePrefix.Length);

        // uint8 context length: OpenSSH signs with an empty context.
        mPrime[contextLengthOffset] = 0;
        hash.CopyTo(mPrime, hashOffset);

        return mPrime;
    }
}
