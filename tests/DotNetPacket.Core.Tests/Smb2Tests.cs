using DotNetPacket.Core;
using DotNetPacket.Protocols.Smb;
using Xunit;

namespace DotNetPacket.Core.Tests;

public class Smb2HeaderTests
{
    [Fact]
    public void Packs_To_64_Bytes_With_Signature()
    {
        var header = new Smb2Header { Command = (ushort)Smb2Command.Negotiate };
        byte[] bytes = header.Pack();

        Assert.Equal(64, bytes.Length);
        Assert.Equal(new byte[] { 0xFE, (byte)'S', (byte)'M', (byte)'B' }, bytes[..4]);
        Assert.Equal((ushort)64, BitConverter.ToUInt16(bytes, 4)); // StructureSize
    }

    [Fact]
    public void RoundTrips()
    {
        var original = new Smb2Header
        {
            Command = (ushort)Smb2Command.Negotiate,
            CreditRequest = 1,
            MessageId = 0x1122334455667788,
            TreeId = 0xABCD,
            SessionId = 0xDEADBEEF,
        };

        var restored = new Smb2Header();
        restored.Unpack(original.Pack());

        Assert.Equal(original.Command, restored.Command);
        Assert.Equal(original.CreditRequest, restored.CreditRequest);
        Assert.Equal(original.MessageId, restored.MessageId);
        Assert.Equal(original.TreeId, restored.TreeId);
        Assert.Equal(original.SessionId, restored.SessionId);
    }
}

// Shares the global Smb2ClientIdentity override with Smb2ClientIdentityTests; same collection => no
// parallel run between them (otherwise an Override(pinned) there races a ClientGuid read here).
[Collection("Smb2ClientIdentityState")]
public class Smb2NegotiateRequestTests
{
    [Fact]
    public void FixedPart_HasExpectedShape()
    {
        var request = new Smb2NegotiateRequest(); // default: 5 dialects incl. 3.1.1
        byte[] body = request.Pack();

        Assert.Equal((ushort)36, BitConverter.ToUInt16(body, 0)); // StructureSize
        Assert.Equal((ushort)5, BitConverter.ToUInt16(body, 2));  // DialectCount
        Assert.Equal((ushort)(Smb2SecurityMode.SigningEnabled | Smb2SecurityMode.SigningRequired), BitConverter.ToUInt16(body, 4));

        // Capabilities are non-zero because SMB 3.x is offered.
        Assert.NotEqual(0u, BitConverter.ToUInt32(body, 8));
    }

    // Walk the negotiate-context list out of a packed request body: returns each
    // context's (type, data) in order and asserts every one starts 8-byte aligned
    // relative to the SMB2 header (MS-SMB2 2.2.3.1).
    private static List<(ushort Type, byte[] Data)> WalkContexts(byte[] body)
    {
        uint contextOffset = BitConverter.ToUInt32(body, 28);
        ushort contextCount = BitConverter.ToUInt16(body, 32);
        var contexts = new List<(ushort, byte[])>();

        int pos = (int)contextOffset - Smb2Header.Size;
        for (int i = 0; i < contextCount; i++)
        {
            // Each context header begins 8-byte aligned from the start of the SMB2 header.
            Assert.Equal(0, (Smb2Header.Size + pos) % 8);
            ushort type = BitConverter.ToUInt16(body, pos);
            ushort dataLen = BitConverter.ToUInt16(body, pos + 2);
            byte[] data = body[(pos + 8)..(pos + 8 + dataLen)];
            contexts.Add((type, data));
            pos += 8 + dataLen;
            pos = (pos + 7) & ~7; // skip trailing pad to the next context
        }

        return contexts;
    }

    [Fact]
    public void Offering311_WithoutServerName_EmitsFourContexts_InWindowsOrder()
    {
        var request = new Smb2NegotiateRequest(); // no ServerName -> netname suppressed
        byte[] body = request.Pack();

        uint contextOffset = BitConverter.ToUInt32(body, 28);
        Assert.Equal(112u, contextOffset);      // relative to header, 8-byte aligned (5 dialects)
        Assert.Equal(0u, contextOffset % 8);
        Assert.Equal((ushort)4, BitConverter.ToUInt16(body, 32)); // NegotiateContextCount

        List<(ushort Type, byte[] Data)> ctx = WalkContexts(body);
        Assert.Equal(
            new[]
            {
                (ushort)Smb2NegotiateContextType.PreauthIntegrityCapabilities,
                (ushort)Smb2NegotiateContextType.EncryptionCapabilities,
                (ushort)Smb2NegotiateContextType.CompressionCapabilities,
                (ushort)Smb2NegotiateContextType.SigningCapabilities,
            },
            ctx.Select(c => c.Type).ToArray());
    }

    [Fact]
    public void Offering311_WithServerName_EmitsFiveContexts_WithNetname()
    {
        var request = new Smb2NegotiateRequest { ServerName = "vm.lab.local" };
        byte[] body = request.Pack();

        Assert.Equal((ushort)5, BitConverter.ToUInt16(body, 32));
        List<(ushort Type, byte[] Data)> ctx = WalkContexts(body);
        Assert.Equal(
            new[]
            {
                (ushort)Smb2NegotiateContextType.PreauthIntegrityCapabilities,
                (ushort)Smb2NegotiateContextType.EncryptionCapabilities,
                (ushort)Smb2NegotiateContextType.CompressionCapabilities,
                (ushort)Smb2NegotiateContextType.NetnameNegotiateContextId,
                (ushort)Smb2NegotiateContextType.SigningCapabilities,
            },
            ctx.Select(c => c.Type).ToArray());

        // Netname body is the dialed host as UTF-16LE, no NUL.
        byte[] netname = ctx.Single(c => c.Type == (ushort)Smb2NegotiateContextType.NetnameNegotiateContextId).Data;
        Assert.Equal("vm.lab.local", System.Text.Encoding.Unicode.GetString(netname));
    }

    [Fact]
    public void CompressionContext_HasWindowsDefaultBody()
    {
        var request = new Smb2NegotiateRequest();
        byte[] body = request.Pack();
        byte[] comp = WalkContexts(body)
            .Single(c => c.Type == (ushort)Smb2NegotiateContextType.CompressionCapabilities).Data;

        // CompressionAlgorithmCount(2) Padding(2)=0 Flags(4)=CHAINED then 4 algorithm ids.
        Assert.Equal((ushort)4, BitConverter.ToUInt16(comp, 0));
        Assert.Equal((ushort)0, BitConverter.ToUInt16(comp, 2));
        Assert.Equal((uint)Smb2CompressionFlags.Chained, BitConverter.ToUInt32(comp, 4));
        Assert.Equal(Smb2CompressionAlgorithm.Lznt1, BitConverter.ToUInt16(comp, 8));
        Assert.Equal(Smb2CompressionAlgorithm.Lz77, BitConverter.ToUInt16(comp, 10));
        Assert.Equal(Smb2CompressionAlgorithm.Lz77Huffman, BitConverter.ToUInt16(comp, 12));
        Assert.Equal(Smb2CompressionAlgorithm.PatternV1, BitConverter.ToUInt16(comp, 14));
        Assert.Equal(8 + 4 * 2, comp.Length);
    }

    [Fact]
    public void EncryptionContext_OffersWindowsFourCipherList()
    {
        var request = new Smb2NegotiateRequest();
        byte[] body = request.Pack();
        byte[] enc = WalkContexts(body)
            .Single(c => c.Type == (ushort)Smb2NegotiateContextType.EncryptionCapabilities).Data;

        // CipherCount(2) then the ids, in the Windows default "Cipher suite order":
        // AES-128-GCM, AES-128-CCM, AES-256-GCM, AES-256-CCM. impacket offers only AES-128-CCM.
        Assert.Equal((ushort)4, BitConverter.ToUInt16(enc, 0)); // CipherCount
        Assert.Equal(Smb2Cipher.Aes128Gcm, BitConverter.ToUInt16(enc, 2));
        Assert.Equal(Smb2Cipher.Aes128Ccm, BitConverter.ToUInt16(enc, 4));
        Assert.Equal(Smb2Cipher.Aes256Gcm, BitConverter.ToUInt16(enc, 6));
        Assert.Equal(Smb2Cipher.Aes256Ccm, BitConverter.ToUInt16(enc, 8));
        Assert.Equal(2 + 4 * 2, enc.Length);
    }

    [Fact]
    public void SigningContext_OffersGmacThenCmac()
    {
        var request = new Smb2NegotiateRequest();
        byte[] body = request.Pack();
        byte[] sign = WalkContexts(body)
            .Single(c => c.Type == (ushort)Smb2NegotiateContextType.SigningCapabilities).Data;

        Assert.Equal((ushort)2, BitConverter.ToUInt16(sign, 0)); // SigningAlgorithmCount
        Assert.Equal(Smb2SigningAlgorithm.AesGmac, BitConverter.ToUInt16(sign, 2));
        Assert.Equal(Smb2SigningAlgorithm.AesCmac, BitConverter.ToUInt16(sign, 4));
    }

    [Fact]
    public void WithoutSmb311_NoContexts()
    {
        var request = new Smb2NegotiateRequest
        {
            Dialects = new List<Smb2Dialect> { Smb2Dialect.Smb202, Smb2Dialect.Smb210 },
        };
        byte[] body = request.Pack();

        Assert.Equal((ushort)0, BitConverter.ToUInt16(body, 32)); // NegotiateContextCount
        Assert.Equal(0u, BitConverter.ToUInt32(body, 28));        // NegotiateContextOffset
        // Fixed 36 + two 2-byte dialects, no contexts.
        Assert.Equal(40, body.Length);
    }

    [Fact]
    public void ClientGuid_Is16Bytes()
    {
        byte[] body = new Smb2NegotiateRequest().Pack();
        byte[] guid = body[12..28];
        Assert.Equal(16, guid.Length);
    }

    [Fact]
    public void ClientGuid_IsStableAcrossInstances()
    {
        // Unlike impacket's per-connection random GUID, two requests from the same host carry the same
        // stable ClientGuid (like a real Windows machine).
        byte[] a = new Smb2NegotiateRequest().Pack()[12..28];
        byte[] b = new Smb2NegotiateRequest().Pack()[12..28];
        Assert.Equal(a, b);
        Assert.Contains(a, x => x != 0); // not all-zero
    }
}

[Collection("Smb2ClientIdentityState")]
public class Smb2ClientIdentityTests
{
    [Fact]
    public void DerivedGuid_IsStable_AndWellFormedV4()
    {
        Smb2ClientIdentity.Override(null); // use the derived value
        byte[] g1 = Smb2ClientIdentity.ClientGuid;
        byte[] g2 = Smb2ClientIdentity.ClientGuid;
        Assert.Equal(g1, g2);                       // stable
        Assert.Equal(0x40, g1[7] & 0xF0);           // version 4
        Assert.Equal(0x80, g1[8] & 0xC0);           // RFC 4122 variant
        Assert.NotSame(g1, g2);                      // a defensive copy each call
    }

    [Fact]
    public void Override_PinsAndRestores()
    {
        var pinned = new byte[16];
        for (int i = 0; i < 16; i++) pinned[i] = (byte)(i + 1);
        try
        {
            Smb2ClientIdentity.Override(pinned);
            Assert.Equal(pinned, Smb2ClientIdentity.ClientGuid);
            Assert.Equal(pinned, new Smb2NegotiateRequest().Pack()[12..28]);
        }
        finally
        {
            Smb2ClientIdentity.Override(null);
        }

        Assert.NotEqual(pinned, Smb2ClientIdentity.ClientGuid); // restored to the derived value
    }

    [Theory]
    [InlineData("00112233-4455-6677-8899-aabbccddeeff")]
    [InlineData("00112233445566778899aabbccddeeff")]
    public void Parse_AcceptsGuidAndHex(string value)
    {
        Assert.Equal(16, Smb2ClientIdentity.Parse(value).Length);
    }
}

public class Smb2CreditTests
{
    [Theory]
    [InlineData(0, 1)]       // no data payload -> 1 credit
    [InlineData(1, 1)]
    [InlineData(65536, 1)]   // exactly 64 KiB -> 1
    [InlineData(65537, 2)]   // one byte over -> 2
    [InlineData(131072, 2)]  // 128 KiB -> 2
    [InlineData(1048576, 16)]// 1 MiB -> 16
    public void CreditCharge_FollowsLargeMtuFormula(int payloadBytes, int expected)
    {
        Assert.Equal((ushort)expected, Smb2Client.CreditChargeForPayload(payloadBytes));
    }
}

public class Smb2NegotiateResponseTests
{
    [Fact]
    public void Parses_FixedFields_And_SecurityBuffer()
    {
        var writer = new ByteWriter(ByteOrder.Little);
        writer.WriteBytes(new byte[Smb2Header.Size]); // header placeholder (parser skips it)

        writer.WriteUInt16(65);                                    // StructureSize
        writer.WriteUInt16((ushort)Smb2SecurityMode.SigningEnabled);
        writer.WriteUInt16((ushort)Smb2Dialect.Smb311);            // DialectRevision
        writer.WriteUInt16(0);                                     // NegotiateContextCount
        writer.WriteBytes(new byte[16]);                           // ServerGuid
        writer.WriteUInt32((uint)Smb2Capabilities.LargeMtu);       // Capabilities
        writer.WriteUInt32(0x100000);                              // MaxTransactSize
        writer.WriteUInt32(0x100000);                              // MaxReadSize
        writer.WriteUInt32(0x100000);                              // MaxWriteSize
        writer.WriteUInt64(0);                                     // SystemTime
        writer.WriteUInt64(0);                                     // ServerStartTime
        writer.WriteUInt16(128);                                   // SecurityBufferOffset
        writer.WriteUInt16(4);                                     // SecurityBufferLength
        writer.WriteUInt32(0);                                     // NegotiateContextOffset
        writer.WriteBytes(new byte[] { 0x60, 0x01, 0x02, 0x03 });  // security buffer at offset 128

        var response = new Smb2NegotiateResponse();
        response.Unpack(writer.ToArray());

        Assert.Equal(Smb2Dialect.Smb311, response.DialectRevision);
        Assert.Equal(Smb2SecurityMode.SigningEnabled, response.SecurityMode);
        Assert.Equal(Smb2Capabilities.LargeMtu, response.Capabilities);
        Assert.Equal((ushort)4, response.SecurityBufferLength);
        Assert.Equal(new byte[] { 0x60, 0x01, 0x02, 0x03 }, response.SecurityBuffer);
    }
}
