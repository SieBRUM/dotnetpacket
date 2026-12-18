using DotNetPacket.Core;
using DotNetPacket.Protocols.Ntlm;
using Xunit;

namespace DotNetPacket.Core.Tests;

public class AvPairsTests
{
    [Fact]
    public void RoundTrips_And_Set_Replaces()
    {
        var pairs = new AvPairs();
        pairs.Set(NtlmAvId.NbDomainName, new byte[] { 1, 2 });
        pairs.Set(NtlmAvId.Flags, new byte[] { 0, 0, 0, 0 });
        pairs.Set(NtlmAvId.Flags, new byte[] { 2, 0, 0, 0 }); // replace

        var reparsed = AvPairs.Parse(pairs.ToArray());
        Assert.Equal(new byte[] { 1, 2 }, reparsed.Get(NtlmAvId.NbDomainName));
        Assert.Equal(new byte[] { 2, 0, 0, 0 }, reparsed.Get(NtlmAvId.Flags));
        Assert.Null(reparsed.Get(NtlmAvId.Timestamp));
    }
}

public class NtlmClientMessageTests
{
    [Fact]
    public void Negotiate_HasSignatureTypeAndVersion()
    {
        byte[] type1 = new NtlmClient().CreateNegotiate();
        Assert.Equal(Ntlm.Signature, type1[..8]);
        Assert.Equal(new byte[] { 0x01, 0x00, 0x00, 0x00 }, type1[8..12]); // message type 1
    }

    [Fact]
    public void Negotiate_OffersBothUnicodeAndOem_ButType3StaysUnicodeOnly()
    {
        // A real Windows SSPI client advertises BOTH charset capabilities in the Type 1 NEGOTIATE
        // (MS-NLMP 4.2.1: NTLMSSP_NEGOTIATE_OEM 0x2 alongside NTLMSSP_NEGOTIATE_UNICODE 0x1); impacket
        // sets UNICODE only. We add OEM to the Type 1 flag word only — the Type 3 AUTHENTICATE flags
        // (offset 60) keep the negotiated UNICODE-only charset, so OEM must NOT appear there.
        uint type1Flags = BitConverter.ToUInt32(new NtlmClient().CreateNegotiate(), 12);
        Assert.Equal(0x1u, type1Flags & 0x1u); // UNICODE
        Assert.Equal(0x2u, type1Flags & 0x2u); // OEM

        byte[] type3 = new NtlmClient().CreateAuthenticate(BuildChallenge(), "WORKGROUP", "labuser", "Passw0rd!").Message;
        uint type3Flags = BitConverter.ToUInt32(type3, 60);
        Assert.Equal(0x1u, type3Flags & 0x1u); // UNICODE still set
        Assert.Equal(0x0u, type3Flags & 0x2u); // OEM NOT set on the AUTHENTICATE
    }

    [Fact]
    public void Authenticate_IsWellFormed_WithMic()
    {
        byte[] challenge = BuildChallenge();
        NtlmAuthResult result = new NtlmClient().CreateAuthenticate(challenge, "WORKGROUP", "labuser", "Passw0rd!");
        byte[] type3 = result.Message;

        Assert.Equal(Ntlm.Signature, type3[..8]);
        Assert.Equal(new byte[] { 0x03, 0x00, 0x00, 0x00 }, type3[8..12]); // message type 3
        Assert.Equal(16, result.SessionKey.Length);

        // MIC lives at offset 72 and must be populated (not left as zeros).
        byte[] mic = type3[72..88];
        Assert.Contains(mic, b => b != 0);
    }

    [Fact]
    public void Authenticate_AddsMsvAvTargetName_FromServerDnsName()
    {
        // A CHALLENGE carrying MsvAvDnsComputerName = "server.lab.test".
        byte[] dns = System.Text.Encoding.Unicode.GetBytes("server.lab.test");
        var ti = new ByteWriter(ByteOrder.Little);
        ti.WriteUInt16((ushort)NtlmAvId.DnsComputerName);
        ti.WriteUInt16((ushort)dns.Length);
        ti.WriteBytes(dns);
        ti.WriteUInt16((ushort)NtlmAvId.EOL);
        ti.WriteUInt16(0);
        byte[] targetInfo = ti.ToArray();

        var w = new ByteWriter(ByteOrder.Little);
        w.WriteBytes(Ntlm.Signature);
        w.WriteUInt32(Ntlm.ChallengeMessage);
        w.WriteUInt16(0); w.WriteUInt16(0); w.WriteUInt32(0); // TargetName (empty)
        w.WriteUInt32((uint)(NtlmNegotiateFlags.NegotiateUnicode | NtlmNegotiateFlags.NegotiateTargetInfo));
        w.WriteBytes(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }); // ServerChallenge
        w.WriteBytes(new byte[8]);                            // Reserved
        int tiOffset = 48;
        w.WriteUInt16((ushort)targetInfo.Length); w.WriteUInt16((ushort)targetInfo.Length); w.WriteUInt32((uint)tiOffset);
        w.WriteBytes(targetInfo);
        byte[] challenge = w.ToArray();

        byte[] type3 = new NtlmClient().CreateAuthenticate(challenge, "WORKGROUP", "labuser", "Passw0rd!").Message;

        // Locate the NtChallengeResponse (security buffer at offset 20: Len@20, Offset@24).
        int ntLen = BitConverter.ToUInt16(type3, 20);
        int ntOff = (int)BitConverter.ToUInt32(type3, 24);
        byte[] ntResp = type3[ntOff..(ntOff + ntLen)];
        // NTLMv2 response = NTProofStr(16) + a 28-byte temp header + AV pairs.
        AvPairs av = AvPairs.Parse(ntResp[(16 + 28)..]);
        byte[]? tn = av.Get(NtlmAvId.TargetName);
        Assert.NotNull(tn);
        Assert.Equal("cifs/server.lab.test", System.Text.Encoding.Unicode.GetString(tn!));
    }

    [Fact]
    public void Authenticate_AddsAllZeroMsvAvChannelBindings_WhenEnabled()
    {
        // A real Windows SMB client emits an all-zero 16-byte MsvAvChannelBindings on a non-TLS
        // channel; impacket omits it. Default off; the SMB login path turns it on.
        byte[] challenge = BuildChallenge();

        byte[] off = new NtlmClient().CreateAuthenticate(challenge, "WORKGROUP", "labuser", "Passw0rd!").Message;
        Assert.Null(ParseNtlmv2AvPairs(off).Get(NtlmAvId.ChannelBindings));

        byte[] on = new NtlmClient { IncludeChannelBindings = true }
            .CreateAuthenticate(challenge, "WORKGROUP", "labuser", "Passw0rd!").Message;
        byte[]? cb = ParseNtlmv2AvPairs(on).Get(NtlmAvId.ChannelBindings);
        Assert.NotNull(cb);
        Assert.Equal(new byte[16], cb!); // all zeros, 16 bytes
    }

    [Fact]
    public void Authenticate_WithKeyExchange_ShipsEncryptedRandomSessionKey()
    {
        // With KeyExchange the Type 3 sets NEGOTIATE_KEY_EXCH and carries a 16-byte
        // EncryptedRandomSessionKey; the returned session key is the random exported key (not the
        // NTLMv2 base key), matching a real Windows SMB client. Without it, neither is present.
        const uint NegotiateKeyExch = 0x40000000;
        byte[] challenge = BuildChallenge();

        var plainClient = new NtlmClient();
        plainClient.CreateNegotiate(); // sets the negotiated flag set (no KEY_EXCH here)
        NtlmAuthResult plain = plainClient.CreateAuthenticate(challenge, "WORKGROUP", "labuser", "Passw0rd!");
        Assert.Equal(0u, BitConverter.ToUInt32(plain.Message, 60) & NegotiateKeyExch); // flags@60: KEY_EXCH clear
        Assert.Equal(0, BitConverter.ToUInt16(plain.Message, 52));                     // SessionKey field empty

        var kxClient = new NtlmClient { KeyExchange = true };
        kxClient.CreateNegotiate(); // KeyExchange adds NEGOTIATE_SEAL | NEGOTIATE_KEY_EXCH to the flags
        NtlmAuthResult kx = kxClient.CreateAuthenticate(challenge, "WORKGROUP", "labuser", "Passw0rd!");
        Assert.Equal(NegotiateKeyExch, BitConverter.ToUInt32(kx.Message, 60) & NegotiateKeyExch); // flags@60: KEY_EXCH set
        int skLen = BitConverter.ToUInt16(kx.Message, 52);
        int skOff = (int)BitConverter.ToUInt32(kx.Message, 56);
        Assert.Equal(16, skLen);
        Assert.NotEqual(new byte[16], kx.Message[skOff..(skOff + skLen)]); // RC4-wrapped key, non-zero
        Assert.Equal(16, kx.SessionKey.Length);
    }

    // Lifts the NTLMv2 target-info AV pairs out of a Type 3 message's NtChallengeResponse.
    private static AvPairs ParseNtlmv2AvPairs(byte[] type3)
    {
        int ntLen = BitConverter.ToUInt16(type3, 20);
        int ntOff = (int)BitConverter.ToUInt32(type3, 24);
        byte[] ntResp = type3[ntOff..(ntOff + ntLen)];
        return AvPairs.Parse(ntResp[(16 + 28)..]); // NTProofStr(16) + temp header(28) + AV pairs
    }

    [Theory]
    [InlineData("ubuntu-dev.corp.local", "UBUNTU-DEV")]   // first label, uppercased
    [InlineData("WIN11-CLIENT", "WIN11-CLIENT")]           // already NetBIOS-shaped
    [InlineData("a_very_long_hostname_1234", "A_VERY_LONG_HOS")] // capped at 15 chars
    [InlineData("host!!name", "HOSTNAME")]                 // illegal chars dropped
    [InlineData("...", "WORKSTATION")]                     // nothing usable -> fallback
    public void NetbiosWorkstationName_ShapesHostName(string host, string expected)
    {
        Assert.Equal(expected, NtlmClient.NetbiosWorkstationName(host));
    }

    [Fact]
    public void Authenticate_SendsNetbiosShapedWorkstation_NotRawHostName()
    {
        // The default workstation must be a NetBIOS-shaped name (uppercase, <=15, legal chars) carried in
        // the Type 3 Workstation field — not empty (impacket's default) and not a raw lowercase host name.
        byte[] challenge = BuildChallenge();
        var client = new NtlmClient();
        byte[] type3 = client.CreateAuthenticate(challenge, "WORKGROUP", "labuser", "Passw0rd!").Message;

        // Workstation security buffer: Len@44, Offset@48 (Type 3 field descriptors).
        int wsLen = BitConverter.ToUInt16(type3, 44);
        int wsOff = (int)BitConverter.ToUInt32(type3, 48);
        string ws = System.Text.Encoding.Unicode.GetString(type3, wsOff, wsLen);

        Assert.Equal(client.Workstation, ws);
        Assert.NotEqual(0, wsLen);                                  // not empty (unlike impacket's default)
        Assert.True(ws.Length <= 15, "NetBIOS names are at most 15 chars");
        Assert.Equal(ws.ToUpperInvariant(), ws);                    // uppercase, like a Windows NetBIOS name
        Assert.All(ws, c => Assert.True(
            c is (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '-' or '_', $"illegal NetBIOS char '{c}'"));
    }

    // A minimal CHALLENGE (Type 2) with Unicode + TargetInfo flags and an EOL-only target info.
    private static byte[] BuildChallenge()
    {
        var writer = new ByteWriter(ByteOrder.Little);
        writer.WriteBytes(Ntlm.Signature);
        writer.WriteUInt32(Ntlm.ChallengeMessage);
        writer.WriteUInt16(0); writer.WriteUInt16(0); writer.WriteUInt32(0); // TargetName fields (empty)
        uint flags = (uint)(NtlmNegotiateFlags.NegotiateUnicode | NtlmNegotiateFlags.NegotiateTargetInfo);
        writer.WriteUInt32(flags);
        writer.WriteBytes(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }); // ServerChallenge
        writer.WriteBytes(new byte[8]);                            // Reserved
        writer.WriteUInt16(4); writer.WriteUInt16(4); writer.WriteUInt32(48); // TargetInfo fields
        writer.WriteBytes(new byte[] { 0, 0, 0, 0 });              // target info: EOL only (at offset 48)
        return writer.ToArray();
    }
}

public class SpnegoTests
{
    [Fact]
    public void InitialToken_IsGssApiFramed()
    {
        byte[] token = Spnego.WrapInitialToken(new byte[] { 0xAA, 0xBB });
        Assert.Equal(0x60, token[0]); // [APPLICATION 0] GSS-API tag
    }

    [Fact]
    public void ResponseToken_RoundTrips()
    {
        byte[] inner = { 0x4E, 0x54, 0x4C, 0x4D, 0x01, 0x02, 0x03 };
        byte[] wrapped = Spnego.WrapResponseToken(inner, mechListMic: new byte[16]);
        byte[] extracted = Spnego.ExtractResponseToken(wrapped);
        Assert.Equal(inner, extracted);
    }
}
