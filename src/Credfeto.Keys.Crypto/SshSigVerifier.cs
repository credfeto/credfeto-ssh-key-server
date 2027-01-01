using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Credfeto.Keys.Crypto;

public static class SshSigVerifier
{
    private const string SSH_SIG_BEGIN = "-----BEGIN SSH SIGNATURE-----";
    private const string SSH_SIG_END = "-----END SSH SIGNATURE-----";
    private const uint SUPPORTED_VERSION = 1;

    public static SshSigVerificationResult Verify(
        string sshSigPem,
        string challenge,
        string expectedKeyType,
        string expectedKeyDataBase64,
        string expectedNamespace
    )
    {
        byte[] sigBytes;

        try
        {
            sigBytes = ParsePem(sshSigPem);
        }
        catch (FormatException)
        {
            return SshSigVerificationResult.InvalidFormat;
        }

        try
        {
            return VerifyCore(
                sigBytes: sigBytes,
                challenge: challenge,
                expectedKeyType: expectedKeyType,
                expectedKeyDataBase64: expectedKeyDataBase64,
                expectedNamespace: expectedNamespace
            );
        }
        catch (InvalidDataException)
        {
            return SshSigVerificationResult.InvalidFormat;
        }
    }

    private static SshSigVerificationResult VerifyCore(
        byte[] sigBytes,
        string challenge,
        string expectedKeyType,
        string expectedKeyDataBase64,
        string expectedNamespace
    )
    {
        ReadOnlySpan<byte> data = sigBytes;

        // Verify magic: "SSHSIG" (6 literal bytes, not length-prefixed)
        if (data.Length < 6 || !data[..6].SequenceEqual("SSHSIG"u8))
        {
            return SshSigVerificationResult.InvalidMagic;
        }

        int pos = 6;

        uint version = SshWireReader.ReadUInt32(data, ref pos);

        if (version != SUPPORTED_VERSION)
        {
            return SshSigVerificationResult.UnsupportedVersion;
        }

        byte[] pubKeyBytes = SshWireReader.ReadStringBytes(data, ref pos);
        string ns = SshWireReader.ReadUtf8String(data, ref pos);
        _ = SshWireReader.ReadStringBytes(data, ref pos); // reserved
        string hashAlgo = SshWireReader.ReadUtf8String(data, ref pos);
        byte[] innerSigBytes = SshWireReader.ReadStringBytes(data, ref pos);

        if (!StringComparer.Ordinal.Equals(x: ns, y: expectedNamespace))
        {
            return SshSigVerificationResult.NamespaceMismatch;
        }

        if (
            !StringComparer.Ordinal.Equals(x: hashAlgo, y: "sha256")
            && !StringComparer.Ordinal.Equals(x: hashAlgo, y: "sha512")
        )
        {
            return SshSigVerificationResult.UnsupportedHashAlgorithm;
        }

        byte[] challengeBytes = Encoding.UTF8.GetBytes(challenge);
        byte[] sighashbuf = BuildSigHashBuf(ns: ns, hashAlgo: hashAlgo, messageBytes: challengeBytes);

        return VerifyKeyAndSignature(
            pubKeyBytes: pubKeyBytes,
            innerSigBytes: innerSigBytes,
            sighashbuf: sighashbuf,
            expectedKeyType: expectedKeyType,
            expectedKeyDataBase64: expectedKeyDataBase64
        );
    }

    private static SshSigVerificationResult VerifyKeyAndSignature(
        byte[] pubKeyBytes,
        byte[] innerSigBytes,
        byte[] sighashbuf,
        string expectedKeyType,
        string expectedKeyDataBase64
    )
    {
        int pkPos = 0;
        ReadOnlySpan<byte> pkSpan = pubKeyBytes;
        string sigKeyType = SshWireReader.ReadUtf8String(pkSpan, ref pkPos);

        if (!StringComparer.Ordinal.Equals(x: sigKeyType, y: expectedKeyType))
        {
            return SshSigVerificationResult.PublicKeyMismatch;
        }

        // expectedKeyDataBase64 is the second field of an authorized_keys-style line
        // (e.g. "AAAAC3NzaC1lZDI1NTE5...") which is itself the full SSH wire-format
        // public key blob, base64-encoded. The signature's embedded public key must be
        // the very same blob: comparing the whole blob covers every field of every key
        // type (an ECDSA key's curve and point, a security key's application).
        if (!Base64KeyData.TryDecode(expectedKeyDataBase64, bytes: out byte[]? expectedKeyWireBytes))
        {
            return SshSigVerificationResult.InvalidFormat;
        }

        int expectedPos = 0;
        ReadOnlySpan<byte> expectedSpan = expectedKeyWireBytes;
        string expectedWireKeyType = SshWireReader.ReadUtf8String(expectedSpan, ref expectedPos);

        if (!StringComparer.Ordinal.Equals(x: expectedWireKeyType, y: expectedKeyType))
        {
            return SshSigVerificationResult.PublicKeyMismatch;
        }

        if (!pkSpan.SequenceEqual(expectedSpan))
        {
            return SshSigVerificationResult.PublicKeyMismatch;
        }

        return VerifyByKeyType(
            sigKeyType: sigKeyType,
            pkSpan: pkSpan,
            pkPos: pkPos,
            innerSigBytes: innerSigBytes,
            sighashbuf: sighashbuf
        );
    }

    private static SshSigVerificationResult VerifyByKeyType(
        string sigKeyType,
        in ReadOnlySpan<byte> pkSpan,
        int pkPos,
        byte[] innerSigBytes,
        byte[] sighashbuf
    )
    {
        return sigKeyType switch
        {
            SshKeyTypes.Ed25519 => VerifyEd25519Sig(
                innerSigBytes: innerSigBytes,
                sighashbuf: sighashbuf,
                keyBytes: SshWireReader.ReadStringBytes(pkSpan, ref pkPos)
            ),
            SshKeyTypes.SkEd25519 => VerifySkEd25519Sig(
                innerSigBytes: innerSigBytes,
                sighashbuf: sighashbuf,
                pkSpan: pkSpan,
                pkPos: pkPos
            ),
            SshKeyTypes.EcdsaNistP384 or SshKeyTypes.EcdsaNistP521 => EcdsaSigVerifier.Verify(
                keyType: sigKeyType,
                pkSpan: pkSpan,
                pkPos: pkPos,
                innerSigBytes: innerSigBytes,
                sighashbuf: sighashbuf
            ),
            SshKeyTypes.MlDsa87P384 => VerifyMlDsaP384Sig(
                innerSigBytes: innerSigBytes,
                sighashbuf: sighashbuf,
                pkSpan: pkSpan,
                pkPos: pkPos
            ),
            SshKeyTypes.MlDsa44Ed25519 => MlDsaEd25519SigVerifier.Verify(
                keyBytes: SshWireReader.ReadStringBytes(pkSpan, ref pkPos),
                innerSigBytes: innerSigBytes,
                sighashbuf: sighashbuf
            ),
            _ => SshSigVerificationResult.UnsupportedKeyType,
        };
    }

    private static SshSigVerificationResult VerifyMlDsaP384Sig(
        byte[] innerSigBytes,
        byte[] sighashbuf,
        in ReadOnlySpan<byte> pkSpan,
        int pkPos
    )
    {
        byte[] keyBytes = SshWireReader.ReadStringBytes(pkSpan, ref pkPos);

        return MlDsaP384SigVerifier.Verify(keyBytes: keyBytes, innerSigBytes: innerSigBytes, sighashbuf: sighashbuf);
    }

    private static SshSigVerificationResult VerifyEd25519Sig(byte[] innerSigBytes, byte[] sighashbuf, byte[] keyBytes)
    {
        int pos = 0;
        ReadOnlySpan<byte> sigSpan = innerSigBytes;
        string sigType = SshWireReader.ReadUtf8String(sigSpan, ref pos);

        if (!StringComparer.Ordinal.Equals(x: sigType, y: SshKeyTypes.Ed25519))
        {
            return SshSigVerificationResult.InvalidFormat;
        }

        byte[] rawSig = SshWireReader.ReadStringBytes(sigSpan, ref pos);

        if (rawSig.Length != Ed25519Verifier.SIGNATURE_LENGTH)
        {
            return SshSigVerificationResult.InvalidFormat;
        }

        return Ed25519Verifier.Verify(publicKey: keyBytes, message: sighashbuf, signature: rawSig)
            ? SshSigVerificationResult.Valid
            : SshSigVerificationResult.InvalidSignature;
    }

    private static SshSigVerificationResult VerifySkEd25519Sig(
        byte[] innerSigBytes,
        byte[] sighashbuf,
        in ReadOnlySpan<byte> pkSpan,
        int pkPos
    )
    {
        byte[] keyBytes = SshWireReader.ReadStringBytes(pkSpan, ref pkPos);

        // Read application from public key (after the key bytes)
        string application = SshWireReader.ReadUtf8String(pkSpan, ref pkPos);

        int pos = 0;
        ReadOnlySpan<byte> sigSpan = innerSigBytes;
        string sigType = SshWireReader.ReadUtf8String(sigSpan, ref pos);

        if (!StringComparer.Ordinal.Equals(x: sigType, y: SshKeyTypes.SkEd25519))
        {
            return SshSigVerificationResult.InvalidFormat;
        }

        byte[] rawSig = SshWireReader.ReadStringBytes(sigSpan, ref pos);
        byte flags = SshWireReader.ReadByte(sigSpan, ref pos);
        uint counter = SshWireReader.ReadUInt32(sigSpan, ref pos);

        if (rawSig.Length != Ed25519Verifier.SIGNATURE_LENGTH)
        {
            return SshSigVerificationResult.InvalidFormat;
        }

        byte[] appHash = SHA256.HashData(Encoding.UTF8.GetBytes(application));
        byte[] clientDataHash = SHA256.HashData(sighashbuf);
        byte[] authData = new byte[32 + 1 + 4 + 32];
        appHash.CopyTo(authData, 0);
        authData[32] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(authData.AsSpan(start: 33, length: 4), counter);
        clientDataHash.CopyTo(authData, 37);

        return Ed25519Verifier.Verify(publicKey: keyBytes, message: authData, signature: rawSig)
            ? SshSigVerificationResult.Valid
            : SshSigVerificationResult.InvalidSignature;
    }

    private static byte[] BuildSigHashBuf(string ns, string hashAlgo, byte[] messageBytes)
    {
        byte[] h = hashAlgo switch
        {
            "sha256" => SHA256.HashData(messageBytes),
            "sha512" => SHA512.HashData(messageBytes),
            _ => throw new InvalidDataException($"Unsupported hash algorithm: {hashAlgo}"),
        };

        byte[] nsBytes = Encoding.UTF8.GetBytes(ns);
        byte[] algoBytes = Encoding.UTF8.GetBytes(hashAlgo);

        // Per OpenSSH PROTOCOL.sshsig "Sig computation": the signed blob is
        // "SSHSIG" (6) + string(ns) (4+len) + string("") (4) + string(algo) (4+len) + string(H(m)) (4+len).
        // Unlike the outer envelope, this blob does NOT include the uint32 SIG_VERSION field.
        int totalLen = 6 + 4 + nsBytes.Length + 4 + 4 + algoBytes.Length + 4 + h.Length;
        byte[] buf = new byte[totalLen];
        int offset = 0;

        "SSHSIG"u8.CopyTo(buf.AsSpan(start: 0, length: 6));
        offset = 6;
        WriteString(buf, ref offset, nsBytes);
        WriteUInt32(buf, ref offset, 0); // empty reserved
        WriteString(buf, ref offset, algoBytes);
        WriteString(buf, ref offset, h);

        return buf;
    }

    private static void WriteUInt32(byte[] buf, ref int offset, uint value)
    {
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(start: offset, length: 4), value);
        offset += 4;
    }

    private static void WriteString(byte[] buf, ref int offset, byte[] data)
    {
        WriteUInt32(buf, ref offset, (uint)data.Length);
        data.CopyTo(buf, offset);
        offset += data.Length;
    }

    private static byte[] ParsePem(string pem)
    {
        int beginIdx = pem.IndexOf(value: SSH_SIG_BEGIN, comparisonType: StringComparison.Ordinal);
        int endIdx = pem.IndexOf(value: SSH_SIG_END, comparisonType: StringComparison.Ordinal);

        if (beginIdx < 0 || endIdx < 0 || endIdx <= beginIdx)
        {
            throw new FormatException("Invalid SSH signature PEM format");
        }

        string b64 = pem[(beginIdx + SSH_SIG_BEGIN.Length)..endIdx];
        b64 = b64.Replace(oldValue: "\r\n", newValue: string.Empty, comparisonType: StringComparison.Ordinal)
            .Replace(oldValue: "\n", newValue: string.Empty, comparisonType: StringComparison.Ordinal)
            .Replace(oldValue: "\r", newValue: string.Empty, comparisonType: StringComparison.Ordinal)
            .Replace(oldValue: " ", newValue: string.Empty, comparisonType: StringComparison.Ordinal);

        return Convert.FromBase64String(b64);
    }
}
