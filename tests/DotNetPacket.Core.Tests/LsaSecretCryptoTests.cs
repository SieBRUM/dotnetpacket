using System;
using System.Text;
using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="LsaSecretCrypto"/> (secretsdump LSA-secrets decryption).
/// The vectors are produced and cross-checked by stock impacket v0.13.1 structures/crypto
/// (<c>LSA_SECRET</c>, <c>LSA_SECRET_BLOB</c>, <c>LSA_SECRET_XP</c>, <c>CryptoCommon</c>,
/// <c>dpapi.DPAPI_SYSTEM</c>): impacket decrypts each crafted blob back to the baked cleartext,
/// and these tests assert the C# port reproduces the same bytes.
/// </summary>
public class LsaSecretCryptoTests
{
    // Modern (Vista+/AES) vector: 32-byte LSA key + raw LSA_SECRET -> UTF-16LE cleartext secret.
    private const string ModernKeyHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    private const string ModernLsaHex = "01000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0000000000000000030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc7182949486395a1c2912a21014f677a91883fb9f2ca244fd063efc0981580116a7f335cda758afb626e1fc6f7329e207b9028b5736146d4bf88be245704324be274ac9f422cb5f2174c594db57df1426";
    private const string ModernSecretHex = "4c00610062005300650063007200650074002100500061007300730077003000720064002d00730061006d0070006c006500";
    private const string ModernSecretText = "LabSecret!Passw0rd-sample";

    // Legacy (pre-Vista) vector: 32-byte LSA key + length-prefixed DES ciphertext -> raw secret bytes.
    private const string LegacyKeyHex = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
    private const string LegacyValueHex = "2000000072bde712474d87cf020a51319994a84aa879181a604b6d07ca127e750e042759";
    private const string LegacySecretHex = "4c65676163795365637265742d30313233";

    // DPAPI_SYSTEM vector: decrypted secret -> machine + user DPAPI keys.
    private const string DpapiSystemPlainHex = "010000000102030405060708090a0b0c0d0e0f10111213146465666768696a6b6c6d6e6f7071727374757677";
    private const string DpapiMachineHex = "0102030405060708090a0b0c0d0e0f1011121314";
    private const string DpapiUserHex = "6465666768696a6b6c6d6e6f7071727374757677";

    [Fact]
    public void DecryptModern_MatchesImpacket()
    {
        byte[] key = Convert.FromHexString(ModernKeyHex);
        byte[] lsa = Convert.FromHexString(ModernLsaHex);

        byte[] secret = LsaSecretCrypto.DecryptModern(key, lsa);

        Assert.Equal(ModernSecretHex, Convert.ToHexString(secret).ToLowerInvariant());
        Assert.Equal(ModernSecretText, Encoding.Unicode.GetString(secret));
    }

    [Fact]
    public void DecryptLegacy_MatchesImpacket()
    {
        byte[] key = Convert.FromHexString(LegacyKeyHex);
        byte[] value = Convert.FromHexString(LegacyValueHex);

        byte[] secret = LsaSecretCrypto.DecryptLegacy(key, value);

        Assert.Equal(LegacySecretHex, Convert.ToHexString(secret).ToLowerInvariant());
    }

    [Fact]
    public void Sha256DeriveKey_MatchesImpacketDerivation()
    {
        // Re-derive the modern key step independently and confirm it decrypts the body.
        byte[] key = Convert.FromHexString(ModernKeyHex);
        byte[] lsa = Convert.FromHexString(ModernLsaHex);
        byte[] encryptedData = lsa[28..];
        byte[] salt = encryptedData[..32];

        byte[] derived = LsaSecretCrypto.Sha256DeriveKey(key, salt);
        byte[] plain = SamLocalCrypto.DecryptAesCbc(derived, encryptedData[32..], new byte[16]);
        byte[] secret = LsaSecretCrypto.ParseSecretBlob(plain);

        Assert.Equal(ModernSecretHex, Convert.ToHexString(secret).ToLowerInvariant());
    }

    [Fact]
    public void DecodeDpapiSystem_SplitsMachineAndUserKeys()
    {
        byte[] plain = Convert.FromHexString(DpapiSystemPlainHex);

        LsaSecretCrypto.DpapiSystemKeys keys = LsaSecretCrypto.DecodeDpapiSystem(plain);

        Assert.Equal(1u, keys.Version);
        Assert.Equal(DpapiMachineHex, Convert.ToHexString(keys.MachineKey).ToLowerInvariant());
        Assert.Equal(DpapiUserHex, Convert.ToHexString(keys.UserKey).ToLowerInvariant());
    }
}
