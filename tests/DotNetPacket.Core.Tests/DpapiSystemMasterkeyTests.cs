using System;
using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="DpapiSystemMasterkey"/>, the offline DPAPI <em>system</em>
/// (machine) masterkey decrypt. The crafted system masterkey file (full 128-byte MasterKeyFile
/// header + a CALG_HMAC/CALG_AES_256 MasterKey blob) was built with impacket's own primitives and
/// confirmed to decrypt, under stock impacket's <c>MasterKey.decrypt(machineKey)</c>, to the known
/// 64-byte master key below — the DPAPI_SYSTEM machine key is fed directly, with no SID+password
/// derivation, exactly as impacket's <c>examples/dpapi.py</c> MASTERKEY no-SID path. No Windows
/// artifacts or real secrets needed.
/// </summary>
public class DpapiSystemMasterkeyTests
{
    // Full masterkey file: MasterKeyFile header (128B) + MasterKey (Version/Salt/Iter/HashAlgo=0x8009/CryptAlgo=0x6610/data).
    private const string FileHex =
        "020000000000000000000000300031003200330034003500360037002d0038003900610062002d0063006400650066002d0030003100320033002d00340035003600370038003900610062006300640065006600000000000000000000000000900000000000000000000000000000000000000000000000000000000000000002000000fedcba98765432100123456789abcdef401f000009800000106600002b89101531a111fb5c462bd100425dd2b168d070234bfe851f1ee747057cb1647d86a6076d15943ad6971950768af4d70e2cba77e444e6091ac8586637f686c27e926c55c0fd91b487bfdf1f3ba5c9b3cb1bcbf0386519b57480ca4672311b8f609550f80edd1817b3ca75ecda72ebf1";

    // The 20-byte DPAPI_SYSTEM machine key that protects the file (recovered from the DPAPI_SYSTEM LSA secret).
    private const string MachineKeyHex = "1122334455667788990011223344556677889900";

    // The expected decrypted 64-byte master key (stock impacket agrees).
    private const string ExpectedMasterKeyHex =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";

    [Fact]
    public void Decrypt_WithMachineKey_MatchesImpacket()
    {
        byte[] file = Convert.FromHexString(FileHex);
        byte[] machineKey = Convert.FromHexString(MachineKeyHex);

        byte[]? masterKey = DpapiSystemMasterkey.Decrypt(file, machineKey);

        Assert.NotNull(masterKey);
        Assert.Equal(64, masterKey!.Length);
        Assert.Equal(ExpectedMasterKeyHex, Convert.ToHexString(masterKey).ToLowerInvariant());
    }

    [Fact]
    public void Decrypt_WrongKey_ReturnsNull()
    {
        byte[] file = Convert.FromHexString(FileHex);
        byte[] wrongKey = new byte[20]; // all-zero DPAPI_SYSTEM key: HMAC check must fail

        Assert.Null(DpapiSystemMasterkey.Decrypt(file, wrongKey));
    }

    [Fact]
    public void DecryptWithSystemKeys_FallsBackToMachineKey()
    {
        byte[] file = Convert.FromHexString(FileHex);
        byte[] machineKey = Convert.FromHexString(MachineKeyHex);
        byte[] userKey = new byte[20]; // user key does not match -> must fall back to the machine key

        (byte[]? masterKey, DpapiSystemMasterkey.SystemKeyKind matched) =
            DpapiSystemMasterkey.DecryptWithSystemKeys(file, machineKey, userKey);

        Assert.Equal(DpapiSystemMasterkey.SystemKeyKind.Machine, matched);
        Assert.NotNull(masterKey);
        Assert.Equal(ExpectedMasterKeyHex, Convert.ToHexString(masterKey!).ToLowerInvariant());
    }

    [Fact]
    public void DecryptWithSystemKeys_PrefersUserKey()
    {
        byte[] file = Convert.FromHexString(FileHex);
        // The file is protected under MachineKeyHex. Pass it as the USER key to prove user is tried first.
        byte[] userKey = Convert.FromHexString(MachineKeyHex);
        byte[] machineKey = new byte[20];

        (byte[]? masterKey, DpapiSystemMasterkey.SystemKeyKind matched) =
            DpapiSystemMasterkey.DecryptWithSystemKeys(file, machineKey, userKey);

        Assert.Equal(DpapiSystemMasterkey.SystemKeyKind.User, matched);
        Assert.Equal(ExpectedMasterKeyHex, Convert.ToHexString(masterKey!).ToLowerInvariant());
    }

    [Fact]
    public void DecryptWithSystemKeys_NeitherKey_ReturnsNone()
    {
        byte[] file = Convert.FromHexString(FileHex);

        (byte[]? masterKey, DpapiSystemMasterkey.SystemKeyKind matched) =
            DpapiSystemMasterkey.DecryptWithSystemKeys(file, new byte[20], new byte[20]);

        Assert.Null(masterKey);
        Assert.Equal(DpapiSystemMasterkey.SystemKeyKind.None, matched);
    }
}
