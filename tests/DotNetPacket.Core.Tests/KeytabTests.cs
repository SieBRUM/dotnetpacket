using System.Text;
using DotNetPacket.Protocols.Krb5;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="Keytab"/> against bytes produced by stock impacket
/// (<c>impacket.krb5.keytab</c>, v0.13.1). The keytab was built with impacket's own
/// <c>Keytab</c>/<c>KeytabEntry</c>/<c>KeytabPrincipal</c>/<c>KeyBlock</c>/<c>CountedOctetString</c>
/// classes: two entries for <c>host/lab.example$@LAB.LOCAL</c> (name-type 1, timestamp 0x5f000000,
/// trailing kvno 2) — one AES256 (enctype 18, key 00..1f) and one RC4 (enctype 23, key 16×aa).
/// </summary>
public sealed class KeytabTests
{
    // Full keytab file bytes dumped by impacket's Keytab.getData() — magic 0x0502,
    // two size-prefixed entries, each ending with the optional trailing uint32 kvno.
    private const string KeytabHex = "050200000052000200094c41422e4c4f43414c0004686f7374000c6c61622e6578616d706c6524000000015f0000000200120020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000000200000042000200094c41422e4c4f43414c0004686f7374000c6c61622e6578616d706c6524000000015f0000000200170010aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000002";

    private static byte[] KeytabBytes => Convert.FromHexString(KeytabHex);

    [Fact]
    public void Parse_ReadsKnownFields()
    {
        Keytab kt = Keytab.Parse(KeytabBytes);

        Assert.Equal(2, kt.Entries.Count);

        KeytabEntry aes = kt.Entries[0];
        Assert.False(aes.Deleted);
        Assert.Equal("host/lab.example$@LAB.LOCAL", aes.Principal.PrettyPrint());
        Assert.Equal(new[] { "host", "lab.example$" }, aes.Principal.Components.Select(c => Encoding.UTF8.GetString(c)));
        Assert.Equal("LAB.LOCAL", aes.Principal.RealmString);
        Assert.Equal(1u, aes.Principal.NameType);
        Assert.Equal(0x5f000000u, aes.Timestamp);
        Assert.Equal((byte)2, aes.Vno8);
        Assert.Equal(2u, aes.Kvno);
        Assert.Equal((ushort)KeytabEnctype.Aes256, aes.KeyBlock.KeyType);
        Assert.Equal("Aes256", aes.KeyBlock.PrettyKeyType());
        Assert.Equal(Enumerable.Range(0, 32).Select(i => (byte)i).ToArray(), aes.KeyBlock.KeyValue);

        KeytabEntry rc4 = kt.Entries[1];
        Assert.False(rc4.Deleted);
        Assert.Equal("host/lab.example$@LAB.LOCAL", rc4.Principal.PrettyPrint());
        Assert.Equal(1u, rc4.Principal.NameType);
        Assert.Equal(0x5f000000u, rc4.Timestamp);
        Assert.Equal(2u, rc4.Kvno);
        Assert.Equal((ushort)KeytabEnctype.Rc4, rc4.KeyBlock.KeyType);
        Assert.Equal("Rc4", rc4.KeyBlock.PrettyKeyType());
        Assert.Equal(Enumerable.Repeat((byte)0xaa, 16).ToArray(), rc4.KeyBlock.KeyValue);
    }

    [Fact]
    public void GetData_RoundTripsByteForByte()
    {
        byte[] original = KeytabBytes;
        Keytab kt = Keytab.Parse(original);
        byte[] reserialized = kt.GetData();

        Assert.Equal(original, reserialized);
    }

    [Fact]
    public void Parse_RejectsWrongMagic()
    {
        byte[] bad = KeytabBytes;
        bad[0] = 0x05;
        bad[1] = 0x04; // 0x0504 is the ccache magic, not a keytab
        Assert.Throws<NotSupportedException>(() => Keytab.Parse(bad));
    }
}
