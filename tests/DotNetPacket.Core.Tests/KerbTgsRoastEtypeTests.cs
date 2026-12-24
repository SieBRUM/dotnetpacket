using DotNetPacket.Protocols.Krb5;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Pins the $krb5tgs$ layout for both the RC4 downgrade (checksum = leading 16 bytes) and the AES
/// path (checksum = trailing 12 bytes), matching impacket's GetUserSPNs output. The AES path is the
/// one exercised by get-userspns' 'aes' toggle (and by any AES-only service account). Deterministic;
/// no network.
/// </summary>
public class KerbTgsRoastEtypeTests
{
    [Fact]
    public void Aes256PutsTwelveByteChecksumLast()
    {
        // 12-byte tag tail, 4-byte body (arbitrary) — etype 18.
        byte[] cipher = Convert.FromHexString("aabbccdd" + "0102030405060708090a0b0c");
        string s = KerbTgsRoast.Hashcat(Krb5Constants.Aes256CtsHmacSha1, "svc", "lab.local", "HOST/vm.lab.local", cipher);
        Assert.Equal("$krb5tgs$18$svc$LAB.LOCAL$*HOST/vm.lab.local*$0102030405060708090a0b0c$aabbccdd", s);
    }

    [Fact]
    public void Rc4PutsSixteenByteChecksumFirst()
    {
        byte[] cipher = Convert.FromHexString("000102030405060708090a0b0c0d0e0f" + "deadbeef"); // 16-byte sum + body
        string s = KerbTgsRoast.Hashcat(Krb5Constants.Rc4Hmac, "svc", "lab.local", "HOST/vm.lab.local", cipher);
        Assert.Equal("$krb5tgs$23$*svc$LAB.LOCAL$HOST/vm.lab.local*$000102030405060708090a0b0c0d0e0f$deadbeef", s);
    }
}
