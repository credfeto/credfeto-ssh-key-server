using System;
using System.Buffers.Binary;
using System.Linq;
using System.Text;
using FunFair.Test.Common;
using Xunit;

namespace Credfeto.Keys.Crypto.Tests;

// Signatures made by OpenSSH itself (10.6p2, and 10.7p2 for ssh-mldsa87-p384) (see OpenSshFixtures), so these tests pin the
// verifier to what real clients send rather than to a re-implementation of the format.
public sealed class OpenSshSigVerifierTests : TestBase
{
    private const int ML_DSA_44_SIGNATURE_LENGTH = 2420;
    private const int ML_DSA_87_SIGNATURE_LENGTH = 4627;

    [Theory]
    [InlineData(
        OpenSshFixtures.ML_DSA_87_P384_KEY_TYPE,
        OpenSshFixtures.ML_DSA_87_P384_KEY_DATA,
        OpenSshFixtures.ML_DSA_87_P384_SIGNATURE
    )]
    [InlineData(
        OpenSshFixtures.ML_DSA_44_ED25519_KEY_TYPE,
        OpenSshFixtures.ML_DSA_44_ED25519_KEY_DATA,
        OpenSshFixtures.ML_DSA_44_ED25519_SIGNATURE
    )]
    [InlineData(
        OpenSshFixtures.ECDSA_NISTP384_KEY_TYPE,
        OpenSshFixtures.ECDSA_NISTP384_KEY_DATA,
        OpenSshFixtures.ECDSA_NISTP384_SIGNATURE
    )]
    [InlineData(
        OpenSshFixtures.ECDSA_NISTP521_KEY_TYPE,
        OpenSshFixtures.ECDSA_NISTP521_KEY_DATA,
        OpenSshFixtures.ECDSA_NISTP521_SIGNATURE
    )]
    public static void GenuineOpenSshSignatureIsValid(string keyType, string keyData, string signature)
    {
        SshSigVerificationResult result = Verify(
            keyType: keyType,
            keyData: keyData,
            signature: signature,
            challenge: OpenSshFixtures.CHALLENGE
        );

        Assert.Equal(expected: SshSigVerificationResult.Valid, actual: result);
    }

    [Theory]
    [InlineData(
        OpenSshFixtures.ML_DSA_87_P384_KEY_TYPE,
        OpenSshFixtures.ML_DSA_87_P384_KEY_DATA,
        OpenSshFixtures.ML_DSA_87_P384_SIGNATURE
    )]
    [InlineData(
        OpenSshFixtures.ML_DSA_44_ED25519_KEY_TYPE,
        OpenSshFixtures.ML_DSA_44_ED25519_KEY_DATA,
        OpenSshFixtures.ML_DSA_44_ED25519_SIGNATURE
    )]
    [InlineData(
        OpenSshFixtures.ECDSA_NISTP384_KEY_TYPE,
        OpenSshFixtures.ECDSA_NISTP384_KEY_DATA,
        OpenSshFixtures.ECDSA_NISTP384_SIGNATURE
    )]
    [InlineData(
        OpenSshFixtures.ECDSA_NISTP521_KEY_TYPE,
        OpenSshFixtures.ECDSA_NISTP521_KEY_DATA,
        OpenSshFixtures.ECDSA_NISTP521_SIGNATURE
    )]
    public static void TamperedMessageIsRejected(string keyType, string keyData, string signature)
    {
        SshSigVerificationResult result = Verify(
            keyType: keyType,
            keyData: keyData,
            signature: signature,
            challenge: OpenSshFixtures.CHALLENGE + "x"
        );

        Assert.Equal(expected: SshSigVerificationResult.InvalidSignature, actual: result);
    }

    // Offsets into the raw composite signature: the first and last byte of the ML-DSA-44 half,
    // then the first and last byte of the Ed25519 half. Either half failing must reject.
    [Theory]
    [InlineData(0)]
    [InlineData(ML_DSA_44_SIGNATURE_LENGTH - 1)]
    [InlineData(ML_DSA_44_SIGNATURE_LENGTH)]
    [InlineData(ML_DSA_44_SIGNATURE_LENGTH + 63)]
    public static void TamperedHalfOfTheMlDsaSignatureIsRejected(int offset)
    {
        string signature = TamperRawSignature(pem: OpenSshFixtures.ML_DSA_44_ED25519_SIGNATURE, offset: offset);

        SshSigVerificationResult result = Verify(
            keyType: OpenSshFixtures.ML_DSA_44_ED25519_KEY_TYPE,
            keyData: OpenSshFixtures.ML_DSA_44_ED25519_KEY_DATA,
            signature: signature,
            challenge: OpenSshFixtures.CHALLENGE
        );

        Assert.Equal(expected: SshSigVerificationResult.InvalidSignature, actual: result);
    }

    // Offsets into the raw composite signature: the first and last byte of the ML-DSA-87 half,
    // a byte inside r, then the last byte of s (counted from the end). Either half failing must
    // reject.
    [Theory]
    [InlineData(0)]
    [InlineData(ML_DSA_87_SIGNATURE_LENGTH - 1)]
    [InlineData(ML_DSA_87_SIGNATURE_LENGTH + 10)]
    [InlineData(-1)]
    public static void TamperedHalfOfTheMlDsaP384SignatureIsRejected(int offset)
    {
        string signature = TamperRawSignature(pem: OpenSshFixtures.ML_DSA_87_P384_SIGNATURE, offset: offset);

        SshSigVerificationResult result = Verify(
            keyType: OpenSshFixtures.ML_DSA_87_P384_KEY_TYPE,
            keyData: OpenSshFixtures.ML_DSA_87_P384_KEY_DATA,
            signature: signature,
            challenge: OpenSshFixtures.CHALLENGE
        );

        Assert.Equal(expected: SshSigVerificationResult.InvalidSignature, actual: result);
    }

    [Fact]
    public void MlDsaP384SignatureFromAnotherKeyIsRejected()
    {
        // A valid signature, but made by a different key from the one being added.
        SshSigVerificationResult result = Verify(
            keyType: OpenSshFixtures.ML_DSA_87_P384_KEY_TYPE,
            keyData: OpenSshFixtures.ML_DSA_87_P384_KEY_DATA,
            signature: OpenSshFixtures.ML_DSA_44_ED25519_SIGNATURE,
            challenge: OpenSshFixtures.CHALLENGE
        );

        Assert.Equal(expected: SshSigVerificationResult.PublicKeyMismatch, actual: result);
    }

    [Fact]
    public void TamperedClassicalHalfOfTheMlDsaP384PublicKeyIsRejected()
    {
        byte[] keyBlob = Convert.FromBase64String(OpenSshFixtures.ML_DSA_87_P384_KEY_DATA);
        keyBlob[^1] ^= 0x01;

        SshSigVerificationResult result = Verify(
            keyType: OpenSshFixtures.ML_DSA_87_P384_KEY_TYPE,
            keyData: Convert.ToBase64String(keyBlob),
            signature: OpenSshFixtures.ML_DSA_87_P384_SIGNATURE,
            challenge: OpenSshFixtures.CHALLENGE
        );

        Assert.Equal(expected: SshSigVerificationResult.PublicKeyMismatch, actual: result);
    }

    [Fact]
    public void TamperedEcdsaSignatureIsRejected()
    {
        // Byte 10 of the raw blob is inside r (after its 4-byte length and leading bytes).
        string signature = TamperRawSignature(pem: OpenSshFixtures.ECDSA_NISTP384_SIGNATURE, offset: 10);

        SshSigVerificationResult result = Verify(
            keyType: OpenSshFixtures.ECDSA_NISTP384_KEY_TYPE,
            keyData: OpenSshFixtures.ECDSA_NISTP384_KEY_DATA,
            signature: signature,
            challenge: OpenSshFixtures.CHALLENGE
        );

        Assert.Equal(expected: SshSigVerificationResult.InvalidSignature, actual: result);
    }

    [Fact]
    public void SignatureFromAnotherKeyIsRejected()
    {
        // A valid signature, but made by a different key from the one being added.
        SshSigVerificationResult result = Verify(
            keyType: OpenSshFixtures.ECDSA_NISTP384_KEY_TYPE,
            keyData: OpenSshFixtures.ECDSA_NISTP384_KEY_DATA,
            signature: OpenSshFixtures.ECDSA_NISTP521_SIGNATURE,
            challenge: OpenSshFixtures.CHALLENGE
        );

        Assert.Equal(expected: SshSigVerificationResult.PublicKeyMismatch, actual: result);
    }

    [Fact]
    public void TamperedClassicalHalfOfTheMlDsaPublicKeyIsRejected()
    {
        byte[] keyBlob = Convert.FromBase64String(OpenSshFixtures.ML_DSA_44_ED25519_KEY_DATA);
        keyBlob[^1] ^= 0x01;

        SshSigVerificationResult result = Verify(
            keyType: OpenSshFixtures.ML_DSA_44_ED25519_KEY_TYPE,
            keyData: Convert.ToBase64String(keyBlob),
            signature: OpenSshFixtures.ML_DSA_44_ED25519_SIGNATURE,
            challenge: OpenSshFixtures.CHALLENGE
        );

        Assert.Equal(expected: SshSigVerificationResult.PublicKeyMismatch, actual: result);
    }

    private static SshSigVerificationResult Verify(string keyType, string keyData, string signature, string challenge)
    {
        return SshSigVerifier.Verify(
            sshSigPem: signature,
            challenge: challenge,
            expectedKeyType: keyType,
            expectedKeyDataBase64: keyData,
            expectedNamespace: OpenSshFixtures.NAMESPACE
        );
    }

    // Flips one byte of the raw signature (the string inside the inner signature blob) and
    // re-armours it, leaving every length and every other field unchanged.
    private static string TamperRawSignature(string pem, int offset)
    {
        string[] lines = pem.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        byte[] blob = Convert.FromBase64String(string.Concat(lines.Skip(1).Take(lines.Length - 2)));

        int pos = 6 + 4; // "SSHSIG" magic + uint32 version

        for (int field = 0; field < 4; field++)
        {
            pos = SkipString(blob: blob, pos: pos); // public key, namespace, reserved, hash algorithm
        }

        pos += 4; // the signature string's own length
        pos = SkipString(blob: blob, pos: pos); // signature type name
        int rawLength = (int)BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(start: pos, length: 4));
        pos += 4; // the raw signature's length

        // A negative offset counts back from the end of the raw signature.
        blob[pos + (offset < 0 ? rawLength + offset : offset)] ^= 0x01;

        StringBuilder sb = new();
        sb.Append(lines[0]).Append('\n');
        string b64 = Convert.ToBase64String(blob);

        for (int i = 0; i < b64.Length; i += 70)
        {
            sb.Append(b64.AsSpan(start: i, length: Math.Min(70, b64.Length - i))).Append('\n');
        }

        sb.Append(lines[^1]).Append('\n');

        return sb.ToString();
    }

    private static int SkipString(byte[] blob, int pos)
    {
        int length = (int)BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(start: pos, length: 4));

        return pos + 4 + length;
    }
}
