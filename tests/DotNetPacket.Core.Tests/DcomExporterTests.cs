using DotNetPacket.Core;
using DotNetPacket.Protocols.Dcerpc;
using DotNetPacket.Protocols.Dcom;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// IObjectExporter (ResolveOxid2 / ServerAlive2) request bytes and the ORPC object-UUID request
/// framing. The ResolveOxid2 stub is asserted against stock impacket (<c>dcomrt.ResolveOxid2</c>)
/// except the NDR alignment pad, which impacket emits as 0xCECE and this port emits as 0x0000
/// (Windows-style, the documented NDR-pad divergence). Sample/lab values only.
/// </summary>
public class DcomExporterTests
{
    [Fact]
    public void ResolveOxid2Request_MatchesImpacketExceptTheAlignmentPad()
    {
        byte[] actual = ObjectExporter.BuildResolveOxid2Request(0x1122334455667788);

        // impacket: 8877665544332211 0100 CECE 01000000 0700  (pad = 0xCECE)
        // ours:     8877665544332211 0100 0000 01000000 0700  (pad = 0x0000)
        string hex = Convert.ToHexString(actual).ToLowerInvariant();
        Assert.Equal("8877665544332211" + "0100" + "0000" + "01000000" + "0700", hex);
    }

    [Fact]
    public void ServerAlive2Request_IsEmpty()
    {
        Assert.Empty(ObjectExporter.BuildServerAlive2Request());
    }

    [Fact]
    public void ResolveOxid2Response_ParsesBindingsIpidAndVersion()
    {
        // Build a spec-correct response with our own structures and parse it back.
        var bindings = new DualStringArray
        {
            StringBindings = new[] { new StringBinding(7, "VM[49668]") },
            SecurityBindings = new[] { new SecurityBinding(9, 0xffff, "cifs/vm") },
        };
        byte[] dsa = bindings.Pack();

        var w = new ByteWriter(ByteOrder.Little);
        w.WriteUInt32(0x00020000);          // ppdsaOxidBindings referent
        w.WriteUInt32((uint)(dsa.Length / 2)); // conformant MaxCount (u16 units)
        w.WriteBytes(dsa);
        w.WriteBytes(Guid.Parse("00000143-aaaa-bbbb-cccc-ddddeeeeffff").ToByteArray());
        w.WriteUInt32(6);                   // authnHint
        w.WriteUInt16(5);                   // COMVERSION major
        w.WriteUInt16(7);                   // COMVERSION minor
        w.WriteUInt32(0);                   // ErrorCode

        ResolveOxid2Result result = ObjectExporter.ParseResolveOxid2Response(w.ToArray());
        Assert.Equal(Guid.Parse("00000143-aaaa-bbbb-cccc-ddddeeeeffff"), result.IpidRemUnknown);
        Assert.Equal(6u, result.AuthnHint);
        Assert.Equal(5, result.ServerVersion.MajorVersion);
        Assert.Equal("VM[49668]", result.Bindings.StringBindings[0].NetworkAddr);
    }

    [Fact]
    public void DcerpcRequest_WithObjectUuid_SetsPfcFlagAndInsertsTheIpidAfterOpnum()
    {
        var ipid = Guid.Parse("00000143-1111-2222-3333-444455556666");
        var request = new DcerpcRequest
        {
            Opnum = 6,
            Stub = new byte[] { 0xAA, 0xBB, 0xCC, 0xDD },
            ObjectUuid = ipid,
        };

        byte[] pdu = request.Pack();

        // pfc_flags is the 4th byte of the common header (rpc_vers, rpc_vers_minor, ptype, pfc_flags).
        Assert.Equal((byte)DcerpcPfcFlags.ObjectUuid,
            (byte)(pdu[3] & (byte)DcerpcPfcFlags.ObjectUuid));

        // Header(16) + alloc_hint(4) + cont_id(2) + opnum(2) = 24, then the 16-byte object UUID.
        byte[] carried = pdu[24..40];
        Assert.Equal(ipid.ToByteArray(), carried);
        // Then the stub.
        Assert.Equal(new byte[] { 0xAA, 0xBB, 0xCC, 0xDD }, pdu[40..44]);
    }

    [Fact]
    public void DcerpcRequest_WithoutObjectUuid_HasNoObjectFlagAndNoInsertedUuid()
    {
        var request = new DcerpcRequest { Opnum = 6, Stub = new byte[] { 0x01, 0x02, 0x03, 0x04 } };
        byte[] pdu = request.Pack();
        Assert.Equal(0, pdu[3] & (byte)DcerpcPfcFlags.ObjectUuid);
        // Stub begins right after opnum (offset 24).
        Assert.Equal(new byte[] { 0x01, 0x02, 0x03, 0x04 }, pdu[24..28]);
    }
}
