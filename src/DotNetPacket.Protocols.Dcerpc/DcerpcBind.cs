using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Builds a DCERPC BIND PDU (DCE 1.1 / MS-RPCE 2.2.2.10) offering a single
/// presentation context: the requested abstract syntax (the target interface)
/// bound to the NDR transfer syntax. Port of impacket's <c>MSRPCBind</c>.
/// </summary>
public sealed class DcerpcBind
{
    public ushort MaxXmitFrag { get; set; } = Dcerpc.DefaultMaxFrag;

    public ushort MaxRecvFrag { get; set; } = Dcerpc.DefaultMaxFrag;

    public uint AssocGroupId { get; set; }

    public ushort ContextId { get; set; }

    public required Guid InterfaceUuid { get; init; }

    public required ushort InterfaceVersionMajor { get; init; }

    public required ushort InterfaceVersionMinor { get; init; }

    public uint CallId { get; set; } = 1;

    /// <summary>
    /// An optional alternate transfer syntax offered as a second presentation context
    /// (context id 1) for the same interface — used to probe NDR64 support (getarch).
    /// </summary>
    public Guid? SecondTransferSyntax { get; set; }

    public ushort SecondTransferVersionMajor { get; set; }

    public ushort SecondTransferVersionMinor { get; set; }

    /// <summary>
    /// When set (and no explicit <see cref="SecondTransferSyntax"/> is given), offer the presentation
    /// contexts a modern Windows RPC client offers: the interface over NDR v2 (context 0, the one calls
    /// use), the same interface over NDR64 (context 1), and the bind-time feature negotiation pseudo
    /// syntax (context 2). impacket offers only the NDR v2 context — see docs/WIRE_DIFF.md.
    /// </summary>
    public bool OfferWindowsContexts { get; set; }

    /// <summary>Optional authentication: the sec_trailer describing the token, if any.</summary>
    public DcerpcSecTrailer? AuthTrailer { get; set; }

    /// <summary>Optional authentication token (e.g. an NTLMSSP NEGOTIATE) carried after the sec_trailer.</summary>
    public byte[]? AuthToken { get; set; }

    /// <summary>The PDU type to emit — BIND by default, or ALTER_CONTEXT for the Kerberos DCE-style third leg.</summary>
    public DcerpcPduType PduType { get; set; } = DcerpcPduType.Bind;

    /// <summary>Serializes the full BIND PDU (header + body + optional auth trailer/token).</summary>
    public byte[] Pack()
    {
        var body = new ByteWriter(ByteOrder.Little);
        body.WriteUInt16(MaxXmitFrag);
        body.WriteUInt16(MaxRecvFrag);
        body.WriteUInt32(AssocGroupId);

        // The transfer syntaxes to offer, one presentation context each. Context 0 is always NDR v2
        // (the one calls use). An explicit SecondTransferSyntax (the getarch NDR64 probe) adds one
        // context; otherwise OfferWindowsContexts adds the NDR64 + BTFN contexts a real Windows client
        // sends. impacket offers only context 0.
        var transfers = new List<(Guid Syntax, ushort Major, ushort Minor)>
        {
            (Dcerpc.NdrTransferSyntax, Dcerpc.NdrVersionMajor, Dcerpc.NdrVersionMinor),
        };
        if (SecondTransferSyntax is not null)
        {
            transfers.Add((SecondTransferSyntax.Value, SecondTransferVersionMajor, SecondTransferVersionMinor));
        }
        else if (OfferWindowsContexts)
        {
            transfers.Add((Dcerpc.Ndr64TransferSyntax, Dcerpc.Ndr64VersionMajor, Dcerpc.Ndr64VersionMinor));
            transfers.Add((Dcerpc.BtfnTransferSyntax, Dcerpc.BtfnVersionMajor, Dcerpc.BtfnVersionMinor));
        }

        body.WriteByte((byte)transfers.Count); // n_context_elem
        body.WriteByte(0);   // reserved
        body.WriteUInt16(0); // reserved2

        for (int i = 0; i < transfers.Count; i++)
        {
            body.WriteUInt16((ushort)(ContextId + i)); // p_cont_id
            body.WriteByte(1); // n_transfer_syn
            body.WriteByte(0); // reserved
            body.WriteBytes(InterfaceUuid.ToByteArray());
            body.WriteUInt16(InterfaceVersionMajor);
            body.WriteUInt16(InterfaceVersionMinor);
            body.WriteBytes(transfers[i].Syntax.ToByteArray());
            body.WriteUInt16(transfers[i].Major);
            body.WriteUInt16(transfers[i].Minor);
        }

        byte[] bodyBytes = body.ToArray();
        byte[] token = AuthToken ?? Array.Empty<byte>();
        bool authenticated = AuthTrailer is not null && token.Length > 0;
        int authLength = authenticated ? token.Length : 0;
        int trailerLength = authenticated ? DcerpcSecTrailer.Size : 0;

        var header = new DcerpcHeader
        {
            PduType = (byte)PduType,
            CallId = CallId,
            FragLength = (ushort)(DcerpcHeader.Size + bodyBytes.Length + trailerLength + authLength),
            AuthLength = (ushort)authLength,
        };

        var writer = new ByteWriter(ByteOrder.Little);
        writer.WriteBytes(header.Pack());
        writer.WriteBytes(bodyBytes);
        if (authenticated)
        {
            writer.WriteBytes(AuthTrailer!.Pack());
            writer.WriteBytes(token);
        }

        return writer.ToArray();
    }
}
