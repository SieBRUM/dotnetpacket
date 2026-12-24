using System;
using System.Security.Cryptography;
using System.Text;
using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Structure + crypto checks for the SAMR admin password reset
/// (SamrSetInformationUser2 / UserInternal4InformationNew, opnum 58) — the net rpc password /
/// smbpasswd admin-set path, port of impacket's hSamrSetPasswordInternal4New. The request layout
/// (UserHandle + all-NULL SAMPR_USER_ALL_INFORMATION template + 532-byte SAMPR_ENCRYPTED_USER_PASSWORD_NEW)
/// and the buffer crypto (key = MD5(salt||sessionKey), RC4 of the right-justified 516-byte password
/// block, salt appended) are verified here; the whole flow is live-validated against the lab DC.
/// </summary>
public class SamrSetPasswordInternal4NewTests
{
    private static readonly byte[] SessionKey = Convert.FromHexString("0123456789abcdef0123456789abcdef");
    private static readonly byte[] Salt = Convert.FromHexString("00112233445566778899aabbccddeeff");

    [Fact]
    public void PasswordBufferIsRightJustifiedAndDecryptsBack()
    {
        const string pwd = "NewP@ssw0rd!23";
        byte[] buf = Samr.BuildInternal4NewPasswordBuffer(pwd, SessionKey, Salt);
        Assert.Equal(532, buf.Length);

        // Byte-for-byte match against stock impacket's hSamrSetPasswordInternal4New buffer for the
        // same session key + salt + password (SHA-256 of its 532-byte output).
        byte[] sha = SHA256.HashData(buf);
        Assert.Equal("47db102dda6168972d4b95825fb52d4154fefd046d20faa350547d2eb5a3dc8c",
            Convert.ToHexString(sha).ToLowerInvariant());

        // Trailing 16 bytes are the cleartext salt.
        Assert.Equal(Salt, buf[^16..]);

        // Decrypt the 516-byte block with key = MD5(salt || sessionKey) and recover the password.
        byte[] key = MD5.HashData(Concat(Salt, SessionKey));
        byte[] plain = DotNetPacket.Protocols.Ntlm.NtlmCrypto.Rc4(key, buf[..516]);
        Assert.Equal(516, plain.Length);

        uint len = BitConverter.ToUInt32(plain, 512);
        byte[] pwdBytes = Encoding.Unicode.GetBytes(pwd);
        Assert.Equal((uint)pwdBytes.Length, len);
        // Password is right-justified inside the 512-byte block (left zero-padded).
        Assert.Equal(pwdBytes, plain[(512 - pwdBytes.Length)..512]);
        for (int i = 0; i < 512 - pwdBytes.Length; i++) Assert.Equal(0, plain[i]);
    }

    [Fact]
    public void RequestLayoutMatchesImpacket()
    {
        byte[] handle = Convert.FromHexString("02000000bdb74f5951143c4dac3b1929450dcb36");
        byte[] req = Samr.EncodeSetPasswordInternal4New(handle, "NewP@ssw0rd!23", SessionKey, Salt);

        // 20-byte handle + 200-byte (class+tag+ALL_INFORMATION) template + 532-byte buffer.
        Assert.Equal(20 + 200 + 532, req.Length);
        Assert.Equal(handle, req[..20]);

        // USER_INFORMATION_CLASS = 0x19 (UserInternal4InformationNew) repeated as the union tag.
        Assert.Equal(0x19, req[20]);
        Assert.Equal(0x00, req[21]);
        Assert.Equal(0x19, req[22]);
        Assert.Equal(0x00, req[23]);

        // The last 532 bytes are the encrypted buffer, ending in the cleartext salt.
        Assert.Equal(Salt, req[^16..]);
    }

    private static byte[] Concat(byte[] a, byte[] b)
    {
        var r = new byte[a.Length + b.Length];
        Array.Copy(a, 0, r, 0, a.Length);
        Array.Copy(b, 0, r, a.Length, b.Length);
        return r;
    }
}
