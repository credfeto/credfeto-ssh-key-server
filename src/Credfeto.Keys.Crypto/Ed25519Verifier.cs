using System;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Credfeto.Keys.Crypto;

internal static class Ed25519Verifier
{
    public const int PUBLIC_KEY_LENGTH = 32;
    public const int SIGNATURE_LENGTH = 64;

    public static bool Verify(in ReadOnlySpan<byte> publicKey, byte[] message, in ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != PUBLIC_KEY_LENGTH || signature.Length != SIGNATURE_LENGTH)
        {
            return false;
        }

        try
        {
            Ed25519PublicKeyParameters key = new(publicKey.ToArray(), 0);
            Ed25519Signer verifier = new();
            verifier.Init(forSigning: false, key);
            verifier.BlockUpdate(message, 0, message.Length);

            return verifier.VerifySignature(signature.ToArray());
        }
        catch (ArgumentException)
        {
            // BouncyCastle throws for a 32-byte value that does not decode to a valid
            // Ed25519 curve point; treat that the same as any other invalid signature.
            return false;
        }
    }
}
