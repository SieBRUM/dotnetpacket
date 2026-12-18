using DotNetPacket.Core;
using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

public class DcerpcHeaderTests
{
    [Fact]
    public void RoundTrips()
    {
        var header = new DcerpcHeader
        {
            PduType = (byte)DcerpcPduType.Bind,
            FragLength = 72,
            CallId = 1,
        };

        var restored = new DcerpcHeader();
        restored.Unpack(header.Pack());

        Assert.Equal(5, restored.MajorVersion);
        Assert.Equal((byte)DcerpcPduType.Bind, restored.PduType);
        Assert.Equal((ushort)72, restored.FragLength);
        Assert.Equal(1u, restored.CallId);
    }
}

public class DcerpcBindTests
{
    [Fact]
    public void EncodesHeaderInterfaceAndTransferSyntax()
    {
        DcerpcInterface iface = DcerpcInterface.Srvsvc;
        var bind = new DcerpcBind
        {
            InterfaceUuid = iface.Uuid,
            InterfaceVersionMajor = iface.VersionMajor,
            InterfaceVersionMinor = iface.VersionMinor,
            CallId = 1,
        };

        byte[] pdu = bind.Pack();

        Assert.Equal((byte)DcerpcPduType.Bind, pdu[2]);                         // PDU type
        Assert.Equal((ushort)pdu.Length, BitConverter.ToUInt16(pdu, 8));       // FragLength == total length

        // Abstract-syntax UUID: 16-byte header + 16-byte bind preamble (max frags,
        // assoc group, context + transfer-syntax-count headers) = offset 32.
        byte[] uuid = pdu[32..48];
        Assert.Equal(iface.Uuid.ToByteArray(), uuid);

        // NDR transfer syntax UUID follows the interface UUID (16) + version (4).
        byte[] ndr = pdu[52..68];
        Assert.Equal(Dcerpc.NdrTransferSyntax.ToByteArray(), ndr);

        // Default: a single presentation context (n_context_elem at body offset 0 = PDU offset 24).
        Assert.Equal(1, pdu[24]);
    }

    [Fact]
    public void OfferWindowsContexts_OffersNdr32_Ndr64_Btfn()
    {
        DcerpcInterface iface = DcerpcInterface.Srvsvc;
        byte[] pdu = new DcerpcBind
        {
            InterfaceUuid = iface.Uuid,
            InterfaceVersionMajor = iface.VersionMajor,
            InterfaceVersionMinor = iface.VersionMinor,
            CallId = 1,
            OfferWindowsContexts = true,
        }.Pack();

        // n_context_elem == 3 (NDR v2, NDR64, BTFN), like a modern Windows RPC client.
        Assert.Equal(3, pdu[24]);

        // Each context is 44 bytes: p_cont_id(2) n_xfer(1) rsvd(1) abstract(16+4) transfer(16+4).
        // The first context element starts at PDU offset 28 (header 16 + 12-byte bind preamble).
        const int ctx0 = 28;
        const int ctxLen = 44;
        Assert.Equal(0, BitConverter.ToUInt16(pdu, ctx0));                      // ctx 0 id
        Assert.Equal(Dcerpc.NdrTransferSyntax.ToByteArray(), pdu[(ctx0 + 24)..(ctx0 + 40)]);

        int ctx1 = ctx0 + ctxLen;
        Assert.Equal(1, BitConverter.ToUInt16(pdu, ctx1));                      // ctx 1 id
        Assert.Equal(Dcerpc.Ndr64TransferSyntax.ToByteArray(), pdu[(ctx1 + 24)..(ctx1 + 40)]);

        int ctx2 = ctx1 + ctxLen;
        Assert.Equal(2, BitConverter.ToUInt16(pdu, ctx2));                      // ctx 2 id
        Assert.Equal(Dcerpc.BtfnTransferSyntax.ToByteArray(), pdu[(ctx2 + 24)..(ctx2 + 40)]);
    }

    [Fact]
    public void RpcmapScanInterfaces_EachBindCarriesTheWindowsThreeContextShapeAndCorrectUuid()
    {
        // The rpcmap bind-scan probes each well-known interface with the same
        // DcerpcPipe.Bind path (OfferWindowsContexts = true), so every probe must
        // carry the modern-Windows NDR v2 + NDR64 + BTFN presentation-context list
        // (divergent from impacket's single NDR v2 context; see docs/WIRE_DIFF.md)
        // and target the interface's own abstract-syntax UUID.
        DcerpcInterface[] scan =
        {
            DcerpcInterface.Epm, DcerpcInterface.Mgmt, DcerpcInterface.Drsuapi,
            DcerpcInterface.Samr, DcerpcInterface.Lsarpc, DcerpcInterface.Srvsvc,
            DcerpcInterface.Wkssvc, DcerpcInterface.Svcctl, DcerpcInterface.Winreg,
            DcerpcInterface.Tsch,
        };

        foreach (DcerpcInterface iface in scan)
        {
            byte[] pdu = new DcerpcBind
            {
                InterfaceUuid = iface.Uuid,
                InterfaceVersionMajor = iface.VersionMajor,
                InterfaceVersionMinor = iface.VersionMinor,
                CallId = 1,
                OfferWindowsContexts = true,
            }.Pack();

            Assert.Equal((byte)DcerpcPduType.Bind, pdu[2]);
            Assert.Equal(3, pdu[24]); // n_context_elem: the three Windows contexts

            // ctx 0 abstract-syntax UUID: ctx 0 starts at PDU offset 28, abstract syntax
            // at +4 (after p_cont_id(2) n_xfer(1) reserved(1)) = offset 32.
            Assert.Equal(iface.Uuid.ToByteArray(), pdu[32..48]);

            // ctx 0 / 1 / 2 transfer syntaxes are NDR v2, NDR64, BTFN in order.
            const int ctx0 = 28, ctxLen = 44;
            Assert.Equal(Dcerpc.NdrTransferSyntax.ToByteArray(), pdu[(ctx0 + 24)..(ctx0 + 40)]);
            Assert.Equal(Dcerpc.Ndr64TransferSyntax.ToByteArray(), pdu[(ctx0 + ctxLen + 24)..(ctx0 + ctxLen + 40)]);
            Assert.Equal(Dcerpc.BtfnTransferSyntax.ToByteArray(), pdu[(ctx0 + 2 * ctxLen + 24)..(ctx0 + 2 * ctxLen + 40)]);
        }
    }

    [Fact]
    public void OfferWindowsContexts_WithAuthTrailer_KeepsTrailerAligned()
    {
        // A sealed/authenticated bind offers the same 3 contexts as a plain one. The body is
        // 12 + 3*44 = 144 bytes (8-aligned), so the sec_trailer follows at PDU offset 16 + 144 = 160
        // with auth_pad_length = 0 — identical trailer layout to the single-context case.
        DcerpcInterface iface = DcerpcInterface.Srvsvc;
        byte[] token = { 0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00 }; // "NTLMSSP\0" (stand-in Type 1)
        byte[] pdu = new DcerpcBind
        {
            InterfaceUuid = iface.Uuid,
            InterfaceVersionMajor = iface.VersionMajor,
            InterfaceVersionMinor = iface.VersionMinor,
            CallId = 1,
            OfferWindowsContexts = true,
            AuthTrailer = new DcerpcSecTrailer { AuthLevel = (byte)DcerpcAuthLevel.PacketPrivacy, AuthContextId = 7 },
            AuthToken = token,
        }.Pack();

        Assert.Equal(3, pdu[24]);                                               // still 3 contexts
        Assert.Equal((ushort)token.Length, BitConverter.ToUInt16(pdu, 10));     // header auth_length == token len

        const int bodyStart = 16;
        const int bodyLen = 12 + 3 * 44;                                        // 144, 8-aligned
        int trailerOffset = bodyStart + bodyLen;                                // 160
        Assert.Equal(0, pdu[trailerOffset + 2]);                                // auth_pad_length == 0
        // The token is the last auth_length bytes of the PDU, right after the 8-byte sec_trailer.
        Assert.Equal(trailerOffset + DcerpcSecTrailer.Size + token.Length, pdu.Length);
        Assert.Equal(token, pdu[(pdu.Length - token.Length)..]);
    }
}

public class DcerpcBindAckTests
{
    [Fact]
    public void ParsesAcceptance()
    {
        // Build a synthetic BIND_ACK: header + body with sec_addr "\PIPE\srvsvc" and result = acceptance.
        var body = new ByteWriter(ByteOrder.Little);
        body.WriteUInt16(4280); // max xmit
        body.WriteUInt16(4280); // max recv
        body.WriteUInt32(0x1234); // assoc group

        byte[] secAddr = System.Text.Encoding.ASCII.GetBytes("\\PIPE\\srvsvc\0");
        body.WriteUInt16((ushort)secAddr.Length);
        body.WriteBytes(secAddr);

        // pad to 4-byte alignment relative to PDU start (16 header + current body length)
        int pos = 16 + body.Length;
        int pad = (4 - (pos % 4)) % 4;
        for (int i = 0; i < pad; i++)
        {
            body.WriteByte(0);
        }

        body.WriteByte(1); // n_results
        body.WriteByte(0);
        body.WriteUInt16(0);
        body.WriteUInt16((ushort)DcerpcBindAck.ContextResult.Acceptance);
        body.WriteUInt16(0); // reason
        body.WriteBytes(new byte[20]); // transfer syntax

        byte[] bodyBytes = body.ToArray();
        var header = new DcerpcHeader
        {
            PduType = (byte)DcerpcPduType.BindAck,
            FragLength = (ushort)(DcerpcHeader.Size + bodyBytes.Length),
        };

        var pdu = new ByteWriter(ByteOrder.Little);
        pdu.WriteBytes(header.Pack());
        pdu.WriteBytes(bodyBytes);

        DcerpcBindAck ack = DcerpcBindAck.Parse(pdu.ToArray());

        Assert.True(ack.Accepted);
        Assert.Equal("\\PIPE\\srvsvc", ack.SecondaryAddress);
        Assert.Equal(DcerpcBindAck.ContextResult.Acceptance, ack.Result);
    }
}
