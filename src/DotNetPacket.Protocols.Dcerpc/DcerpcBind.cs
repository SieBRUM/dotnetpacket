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
    /// When set (and no explicit <see cref="SecondTransferSyntax"/> is given), offer the interface over
    /// NDR v2 (context 0, the one calls use) plus the bind-time feature negotiation pseudo syntax
    /// (context 1). NDR64 is intentionally omitted: we have no NDR64 stub encoder, and Windows prefers
    /// NDR64 when offered alongside NDR v2 for the same abstract syntax, rejecting NDR v2 — which causes
    /// RPC_X_BAD_STUB_DATA when our NDR v2 stubs land on the NDR64 context. impacket offers only the
    /// NDR v2 context — see docs/WIRE_DIFF.md.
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

        // Context 0 is always NDR v2 (the one calls use). An explicit SecondTransferSyntax (the
        // getarch NDR64 probe) adds one context; otherwise OfferWindowsContexts adds the BTFN
        // pseudo-syntax. NDR64 is NOT offered here — see the OfferWindowsContexts doc comment.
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
        int authPad = authenticated ? (4 - ((DcerpcHeader.Size + bodyBytes.Length) % 4)) % 4 : 0;

        var header = new DcerpcHeader
        {
            PduType = (byte)PduType,
            CallId = CallId,
            FragLength = (ushort)(DcerpcHeader.Size + bodyBytes.Length + authPad + trailerLength + authLength),
            AuthLength = (ushort)authLength,
        };
        if (authenticated)
        {
            header.PfcFlags |= (byte)DcerpcPfcFlags.SupportHeaderSign;
            AuthTrailer!.AuthPadLength = (byte)authPad;
        }

        var writer = new ByteWriter(ByteOrder.Little);
        writer.WriteBytes(header.Pack());
        writer.WriteBytes(bodyBytes);
        if (authenticated)
        {
            for (int i = 0; i < authPad; i++) writer.WriteByte(0);
            writer.WriteBytes(AuthTrailer!.Pack());
            writer.WriteBytes(token);
        }

        return writer.ToArray();
    }
}
