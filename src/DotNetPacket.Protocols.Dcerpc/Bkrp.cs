namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// MS-BKRP (BackupKey Remote Protocol) <b>BackuprKey</b> request builder — the live, on-the-wire
/// counterpart to the repo's offline <see cref="DpapiBackupKey"/>. Where <see cref="DpapiBackupKey"/>
/// <i>parses/decrypts</i> a recovered <c>G$BCKUPKEY_*</c> secret, this class builds the single RPC
/// <b>request</b> a client sends to the DC to <i>retrieve</i> the domain backup key in the first place
/// — the remote mode of impacket's <c>dpapi.py backupkeys</c>.
/// </summary>
/// <remarks>
/// <para>
/// Port of <c>impacket/dcerpc/v5/bkrp.py</c>: the <c>BackuprKey</c> NDRCALL (opnum 0 — taken verbatim
/// from the struct's <c>opnum</c> attribute, not guessed) and its <c>hBackuprKey</c> helper. The
/// interface is <c>MSRPC_UUID_BKRP</c> (<c>3dde7c30-165d-11d1-ab8f-00805f14db40</c> v1.0), reached over
/// the <c>\PIPE\protected_storage</c> named pipe (ncacn_np) or via the endpoint mapper (ncacn_ip_tcp).
/// </para>
/// <para>
/// The <c>BackuprKey</c> IN body (<c>impacket/dcerpc/v5/bkrp.py</c> <c>class BackuprKey</c>) is:
/// <list type="bullet">
///   <item><c>pguidActionAgent</c> — a 16-byte GUID selecting the action (RETRIEVE / BACKUP / RESTORE).</item>
///   <item><c>pDataIn</c> — a conformant <c>BYTE_ARRAY</c> (<c>NDRUniConformantArray</c>, item 'c'); empty
///   for the RETRIEVE-backup-key call.</item>
///   <item><c>cbDataIn</c> — the <c>pDataIn</c> length in bytes (mirrors <c>hBackuprKey</c>:
///   <c>len(pDataIn)</c>, or 0 when empty).</item>
///   <item><c>dwParam</c> — a DWORD parameter (0 for RETRIEVE).</item>
/// </list>
/// </para>
/// <para>
/// Faithful, lab-first, request-side only. The one byte-level divergence is the repo-wide one: NDR
/// alignment pad after a non-empty <c>pDataIn</c> is zero-filled by <see cref="NdrWriter"/>, where
/// impacket leaves its heap fill (0xBF). The RETRIEVE call carries an empty <c>pDataIn</c>, so it needs
/// no pad and is byte-identical to impacket. See docs/WIRE_DIFF.md and BkrpTests.cs.
/// </para>
/// </remarks>
public static class Bkrp
{
    /// <summary>
    /// MS-BKRP interface identity (impacket <c>MSRPC_UUID_BKRP</c> =
    /// <c>uuidtup_to_bin(('3dde7c30-165d-11d1-ab8f-00805f14db40', '1.0'))</c>).
    /// </summary>
    public static readonly Guid Uuid = new("3dde7c30-165d-11d1-ab8f-00805f14db40");

    /// <summary>Interface version major (1.0).</summary>
    public const ushort VersionMajor = 1;

    /// <summary>Interface version minor (1.0).</summary>
    public const ushort VersionMinor = 0;

    /// <summary>The named pipe the BackupKey service listens on (ncacn_np).</summary>
    public const string Pipe = @"\PIPE\protected_storage";

    // --- Action GUIDs (impacket/dcerpc/v5/bkrp.py CONSTANTS, via string_to_bin) ---

    /// <summary>
    /// <c>BACKUPKEY_RETRIEVE_BACKUP_KEY_GUID</c> (<c>018FF48A-EABA-40C6-8F6D-72370240E967</c>): retrieve
    /// the current domain backup (public) key — the action <c>dpapi.py backupkeys</c> uses remotely.
    /// </summary>
    public static readonly Guid RetrieveBackupKeyGuid = new("018FF48A-EABA-40C6-8F6D-72370240E967");

    /// <summary>
    /// <c>BACKUPKEY_BACKUP_GUID</c> (<c>7F752B10-178E-11D1-AB8F-00805F14DB40</c>): server-side-wrap a
    /// client secret with the domain backup key.
    /// </summary>
    public static readonly Guid BackupGuid = new("7F752B10-178E-11D1-AB8F-00805F14DB40");

    /// <summary>
    /// <c>BACKUPKEY_RESTORE_GUID</c> (<c>47270C64-2FC7-499B-AC5B-0E37CDCE899A</c>): unwrap a
    /// server-side-wrapped secret (current restore GUID).
    /// </summary>
    public static readonly Guid RestoreGuid = new("47270C64-2FC7-499B-AC5B-0E37CDCE899A");

    /// <summary>
    /// <c>BACKUPKEY_RESTORE_GUID_WIN2K</c> (<c>7FE94D50-178E-11D1-AB8F-00805F14DB40</c>): the legacy
    /// Windows 2000 restore GUID.
    /// </summary>
    public static readonly Guid RestoreGuidWin2k = new("7FE94D50-178E-11D1-AB8F-00805F14DB40");

    /// <summary>The single opnum on this interface: <c>BackuprKey.opnum = 0</c> (bkrp.py).</summary>
    public const ushort OpnumBackuprKey = 0;

    /// <summary>
    /// Builds the <c>BackuprKey</c> (opnum 0) request body. Port of impacket's <c>hBackuprKey</c>
    /// (<c>impacket/dcerpc/v5/bkrp.py</c>): <c>pguidActionAgent</c> (16-byte GUID), <c>pDataIn</c>
    /// (conformant byte array), <c>cbDataIn</c> (= <paramref name="dataIn"/> length, mirroring
    /// <c>hBackuprKey</c>), and <c>dwParam</c>.
    /// </summary>
    /// <param name="actionGuid">The action selector, e.g. <see cref="RetrieveBackupKeyGuid"/>.</param>
    /// <param name="dataIn">The input blob (empty for RETRIEVE; the wrapped secret for BACKUP/RESTORE).</param>
    /// <param name="dwParam">The <c>dwParam</c> DWORD (0 for RETRIEVE).</param>
    public static byte[] BuildBackuprKeyRequest(Guid actionGuid, byte[] dataIn, uint dwParam = 0)
    {
        dataIn ??= Array.Empty<byte>();

        var ndr = new NdrWriter();

        // pguidActionAgent: 16-byte GUID, mixed-endian wire form (impacket string_to_bin == Guid.ToByteArray()).
        ndr.WriteBytes(actionGuid.ToByteArray());

        // pDataIn: NDRUniConformantArray (item 'c') — MaxCount prefix, then the raw bytes.
        ndr.WriteUInt32((uint)dataIn.Length); // conformant MaxCount
        ndr.WriteBytes(dataIn);

        // cbDataIn: DWORD = len(pDataIn), as hBackuprKey sets it. WriteUInt32 realigns to 4,
        // so any NDR pad after a non-empty pDataIn is inserted here (zero-filled; see remarks).
        ndr.WriteUInt32((uint)dataIn.Length);

        // dwParam: DWORD.
        ndr.WriteUInt32(dwParam);

        return ndr.ToArray();
    }

    /// <summary>
    /// Convenience for the live domain-backup-key retrieval: <c>BackuprKey</c> with
    /// <see cref="RetrieveBackupKeyGuid"/>, an empty <c>pDataIn</c> (so <c>cbDataIn = 0</c>) and
    /// <c>dwParam = 0</c> — exactly what <c>dpapi.py backupkeys</c> sends. The response blob feeds the
    /// offline <see cref="DpapiBackupKey"/> parser.
    /// </summary>
    public static byte[] BuildRetrieveBackupKeyRequest() =>
        BuildBackuprKeyRequest(RetrieveBackupKeyGuid, Array.Empty<byte>(), 0);
}
