using System;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace Credfeto.Keys.Crypto;

// ECDSA per RFC 5656: the public key blob is string(key type) string(curve name) string(Q),
// with Q an uncompressed point; the signature blob is string(key type) string(mpint r || mpint s).
// nistp384 signs with SHA-384 and nistp521 with SHA-512.
internal static class EcdsaSigVerifier
{
    public static SshSigVerificationResult Verify(
        string keyType,
        in ReadOnlySpan<byte> pkSpan,
        int pkPos,
        byte[] innerSigBytes,
        byte[] sighashbuf
    )
    {
        if (!TryGetCurve(keyType: keyType, out EcdsaCurve? curve))
        {
            return SshSigVerificationResult.UnsupportedKeyType;
        }

        string keyCurve = SshWireReader.ReadUtf8String(pkSpan, ref pkPos);
        byte[] point = SshWireReader.ReadStringBytes(pkSpan, ref pkPos);

        if (
            !StringComparer.Ordinal.Equals(x: keyCurve, y: curve.Name)
            || point.Length != 1 + 2 * curve.FieldLength
            || point[0] != 0x04
        )
        {
            return SshSigVerificationResult.InvalidFormat;
        }

        if (
            !TryReadSignature(
                keyType: keyType,
                innerSigBytes: innerSigBytes,
                fieldLength: curve.FieldLength,
                out byte[]? signature
            )
        )
        {
            return SshSigVerificationResult.InvalidFormat;
        }

        ECParameters parameters = new()
        {
            Curve = curve.Curve,
            Q = new ECPoint
            {
                X = point.AsSpan(start: 1, length: curve.FieldLength).ToArray(),
                Y = point.AsSpan(start: 1 + curve.FieldLength, length: curve.FieldLength).ToArray(),
            },
        };

        try
        {
            using ECDsa ecdsa = ECDsa.Create(parameters);

            return ecdsa.VerifyData(
                data: sighashbuf,
                signature: signature,
                hashAlgorithm: curve.Hash,
                signatureFormat: DSASignatureFormat.IeeeP1363FixedFieldConcatenation
            )
                ? SshSigVerificationResult.Valid
                : SshSigVerificationResult.InvalidSignature;
        }
        catch (CryptographicException)
        {
            // The point is not on the curve.
            return SshSigVerificationResult.InvalidSignature;
        }
    }

    private static bool TryGetCurve(string keyType, [NotNullWhen(true)] out EcdsaCurve? curve)
    {
        curve = keyType switch
        {
            SshKeyTypes.EcdsaNistP384 => new(
                Name: "nistp384",
                Curve: ECCurve.NamedCurves.nistP384,
                FieldLength: 48,
                Hash: HashAlgorithmName.SHA384
            ),
            SshKeyTypes.EcdsaNistP521 => new(
                Name: "nistp521",
                Curve: ECCurve.NamedCurves.nistP521,
                FieldLength: 66,
                Hash: HashAlgorithmName.SHA512
            ),
            _ => null,
        };

        return curve is not null;
    }

    private static bool TryReadSignature(
        string keyType,
        byte[] innerSigBytes,
        int fieldLength,
        [NotNullWhen(true)] out byte[]? signature
    )
    {
        signature = null;

        int sigPos = 0;
        ReadOnlySpan<byte> sigSpan = innerSigBytes;
        string sigType = SshWireReader.ReadUtf8String(sigSpan, ref sigPos);

        if (!StringComparer.Ordinal.Equals(x: sigType, y: keyType))
        {
            return false;
        }

        byte[] sigBlob = SshWireReader.ReadStringBytes(sigSpan, ref sigPos);
        int blobPos = 0;
        ReadOnlySpan<byte> blobSpan = sigBlob;
        byte[] r = SshWireReader.ReadStringBytes(blobSpan, ref blobPos);
        byte[] s = SshWireReader.ReadStringBytes(blobSpan, ref blobPos);

        byte[] fixedSignature = new byte[2 * fieldLength];

        if (
            !TryWriteFixed(mpint: r, destination: fixedSignature.AsSpan(start: 0, length: fieldLength))
            || !TryWriteFixed(mpint: s, destination: fixedSignature.AsSpan(start: fieldLength, length: fieldLength))
        )
        {
            return false;
        }

        signature = fixedSignature;

        return true;
    }

    // An SSH mpint is big-endian two's complement and carries a leading zero byte when the top
    // bit of a positive value is set; r and s are always positive, so strip zeros and left-pad.
    internal static bool TryWriteFixed(byte[] mpint, in Span<byte> destination)
    {
        ReadOnlySpan<byte> value = mpint;

        if (value.Length > 0 && (value[0] & 0x80) != 0)
        {
            return false;
        }

        while (value.Length > 0 && value[0] == 0)
        {
            value = value[1..];
        }

        if (value.Length == 0 || value.Length > destination.Length)
        {
            return false;
        }

        destination.Clear();
        value.CopyTo(destination[(destination.Length - value.Length)..]);

        return true;
    }

    [DebuggerDisplay("{Name}: {FieldLength} bytes")]
    private sealed record EcdsaCurve(string Name, ECCurve Curve, int FieldLength, HashAlgorithmName Hash);
}
