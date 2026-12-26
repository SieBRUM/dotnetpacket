using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="Bkrp"/>, the MS-BKRP <c>BackuprKey</c> (opnum 0) request builder
/// — the live domain-backup-key retrieval of impacket's <c>dpapi.py backupkeys</c>.
///
/// The reference hex below was produced offline by stock impacket 0.13.1 by instantiating the REQUEST
/// struct, populating it exactly as <c>hBackuprKey</c> does, and calling <c>.getData()</c>:
///
/// <code>
/// from impacket.dcerpc.v5 import bkrp
/// r = bkrp.BackuprKey()
/// r['pguidActionAgent'] = bkrp.BACKUPKEY_RETRIEVE_BACKUP_KEY_GUID
/// r['pDataIn'] = b''        # RETRIEVE carries no input
/// r['cbDataIn'] = 0
/// r['dwParam']  = 0
/// print(bkrp.BackuprKey.opnum, r.getData().hex())
/// # 0 8af48f01baeac6408f6d72370240e967000000000000000000000000
/// r['pDataIn'] = b'ABCDE'; r['cbDataIn'] = 5
/// print(r.getData().hex())
/// # 8af48f01baeac6408f6d72370240e967050000004142434445bfbfbf0500000000000000
/// print(bkrp.MSRPC_UUID_BKRP.hex())                   # 307cde3d5d16d111ab8f00805f14db4001000000
/// print(bkrp.BACKUPKEY_RETRIEVE_BACKUP_KEY_GUID.hex()) # 8af48f01baeac6408f6d72370240e967
/// print(bkrp.BACKUPKEY_BACKUP_GUID.hex())              # 102b757f8e17d111ab8f00805f14db40
/// print(bkrp.BACKUPKEY_RESTORE_GUID.hex())             # 640c2747c72f9b49ac5b0e37cdce899a
/// print(bkrp.BACKUPKEY_RESTORE_GUID_WIN2K.hex())       # 504de97f8e17d111ab8f00805f14db40
/// </code>
///
/// DotNetPacket matches impacket byte-for-byte EXCEPT the one documented divergence shared by the whole
/// port: NDR alignment pad is zero-filled here, where impacket leaves heap fill (0xBF). The RETRIEVE
/// call has an empty <c>pDataIn</c> and therefore no pad, so it is fully byte-identical; the non-empty
/// case below asserts the zero-filled equality and that the only raw difference is in the pad bytes.
/// </summary>
public class BkrpTests
{
    private static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    // Replace impacket's NDR heap-fill pad byte (0xBF) with 0x00 to obtain the DotNetPacket-expected
    // bytes. Safe for these payloads: the GUIDs, the small counts, and "ABCDE" contain no 0xBF byte,
    // so every 0xBF present is alignment pad. (0xAB included for parity with the rest of the suite.)
    private static string ZeroFill(string impacketHex)
    {
        byte[] b = Convert.FromHexString(impacketHex);
        for (int i = 0; i < b.Length; i++)
        {
            if (b[i] == 0xab || b[i] == 0xbf)
            {
                b[i] = 0x00;
            }
        }

        return Hex(b);
    }

    // --- BackuprKey RETRIEVE, empty pDataIn (the dpapi.py backupkeys call) ---

    [Fact]
    public void Retrieve_EmptyDataIn_MatchesImpacketByteForByte()
    {
        // hBackuprKey(RETRIEVE, b'', dwParam=0). Empty pDataIn => no NDR pad => fully identical.
        const string impacket = "8af48f01baeac6408f6d72370240e967000000000000000000000000";
        byte[] stub = Bkrp.BuildBackuprKeyRequest(Bkrp.RetrieveBackupKeyGuid, Array.Empty<byte>(), 0);

        Assert.Equal(impacket, Hex(stub));
        Assert.Equal(28, stub.Length); // 16 GUID + 4 MaxCount(0) + 4 cbDataIn(0) + 4 dwParam(0)
    }

    [Fact]
    public void BuildRetrieveConvenience_EqualsExplicitCall()
    {
        byte[] convenience = Bkrp.BuildRetrieveBackupKeyRequest();
        byte[] explicitCall = Bkrp.BuildBackuprKeyRequest(Bkrp.RetrieveBackupKeyGuid, Array.Empty<byte>(), 0);

        Assert.Equal(Hex(explicitCall), Hex(convenience));
        // and it is the verified impacket RETRIEVE blob
        Assert.Equal("8af48f01baeac6408f6d72370240e967000000000000000000000000", Hex(convenience));
    }

    // --- BackuprKey with a non-empty pDataIn: exercises the conformant-array + pad path ---

    [Fact]
    public void NonEmptyDataIn_MatchesImpacketExceptNdrPad()
    {
        // hBackuprKey(RETRIEVE, b'ABCDE', dwParam=0): 5-byte conformant array then 3 pad bytes
        // (0xBF in impacket) before cbDataIn. DotNetPacket zero-fills the pad.
        const string impacket = "8af48f01baeac6408f6d72370240e967050000004142434445bfbfbf0500000000000000";
        byte[] stub = Bkrp.BuildBackuprKeyRequest(Bkrp.RetrieveBackupKeyGuid, new byte[] { 0x41, 0x42, 0x43, 0x44, 0x45 }, 0);

        // Equal to impacket once its heap-fill pad is zeroed.
        Assert.Equal(ZeroFill(impacket), Hex(stub));

        // The ONLY differences vs raw impacket are the three pad bytes (impacket 0xBF, ours 0x00).
        byte[] raw = Convert.FromHexString(impacket);
        Assert.Equal(raw.Length, stub.Length);
        for (int i = 0; i < raw.Length; i++)
        {
            if (raw[i] != stub[i])
            {
                Assert.Equal(0xbf, raw[i]);
                Assert.Equal(0x00, stub[i]);
            }
        }
    }

    // --- Interface identity + action GUID byte values ---

    [Fact]
    public void InterfaceUuid_MatchesImpacketMsrpcUuidBkrp()
    {
        // impacket MSRPC_UUID_BKRP = <16-byte UUID> + <4-byte version 1.0>.
        Assert.Equal("307cde3d5d16d111ab8f00805f14db40", Hex(Bkrp.Uuid.ToByteArray()));
        Assert.Equal((ushort)1, Bkrp.VersionMajor);
        Assert.Equal((ushort)0, Bkrp.VersionMinor);
        Assert.Equal((ushort)0, Bkrp.OpnumBackuprKey); // BackuprKey.opnum == 0
    }

    [Fact]
    public void ActionGuids_MatchImpacketByteValues()
    {
        Assert.Equal("8af48f01baeac6408f6d72370240e967", Hex(Bkrp.RetrieveBackupKeyGuid.ToByteArray()));
        Assert.Equal("102b757f8e17d111ab8f00805f14db40", Hex(Bkrp.BackupGuid.ToByteArray()));
        Assert.Equal("640c2747c72f9b49ac5b0e37cdce899a", Hex(Bkrp.RestoreGuid.ToByteArray()));
        Assert.Equal("504de97f8e17d111ab8f00805f14db40", Hex(Bkrp.RestoreGuidWin2k.ToByteArray()));
    }
}
