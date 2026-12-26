namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// MS-EVEN (the legacy EventLog Remoting Protocol) <b>read / recon</b> request-body
/// builders. Faithful port of the request side of impacket's
/// <c>dcerpc.v5.even</c> helpers — same NDR field population, pointer wrapping, and
/// the <c>MajorVersion</c>/<c>MinorVersion</c>, read-flag and byte-count defaults the
/// <c>hElfr*</c> helpers use. These produce only the NDR request body; a caller drives
/// each at the opnum named on its method with <see cref="DcerpcPipe"/> over the
/// <c>\eventlog</c> named pipe. Read-only recon (open a log, count/oldest, read
/// records); the clear/backup/report write opnums are deliberately not ported.
/// Lab use only. No invented divergence beyond the repo-wide
/// <see cref="NdrWriter"/> referent-id scheme.
/// <para>Source: <c>impacket/dcerpc/v5/even.py</c> (MSRPC_UUID_EVEN, the
/// <c>Elfr*</c> NDRCALLs and their <c>hElfr*</c> helper functions).</para>
/// </summary>
public static class Even
{
    /// <summary>
    /// MS-EVEN interface UUID (<c>even.MSRPC_UUID_EVEN</c>, version 0.0):
    /// <c>82273FDC-E32A-18C3-3F78-827929DC23EA</c>.
    /// </summary>
    public static readonly Guid InterfaceUuid = new("82273fdc-e32a-18c3-3f78-827929dc23ea");

    /// <summary>MS-EVEN interface version major (<c>even.MSRPC_UUID_EVEN</c> = 0.0).</summary>
    public const ushort InterfaceVersionMajor = 0;

    /// <summary>MS-EVEN interface version minor (<c>even.MSRPC_UUID_EVEN</c> = 0.0).</summary>
    public const ushort InterfaceVersionMinor = 0;

    /// <summary>
    /// The MS-EVEN endpoint as a bindable <see cref="DcerpcInterface"/>: UUID/version 0.0
    /// over the <c>\eventlog</c> named pipe (ncacn_np). Convenience for wiring an example.
    /// </summary>
    public static readonly DcerpcInterface Interface =
        new("even", InterfaceUuid, InterfaceVersionMajor, InterfaceVersionMinor, "eventlog");

    // ---- Opnums (from the NDRCALL.opnum attributes in even.py; NOT guessed) ----

    /// <summary>ElfrNumberOfRecords opnum (MS-EVEN 3.1.4.18, even.py Opnum 4).</summary>
    public const ushort OpnumNumberOfRecords = 4;

    /// <summary>ElfrOldestRecord opnum (MS-EVEN 3.1.4.19, even.py Opnum 5).</summary>
    public const ushort OpnumOldestRecord = 5;

    /// <summary>ElfrOpenELW opnum (MS-EVEN 3.1.4.3, even.py Opnum 7).</summary>
    public const ushort OpnumOpenELW = 7;

    /// <summary>ElfrOpenBELW opnum (MS-EVEN 3.1.4.1, even.py Opnum 9).</summary>
    public const ushort OpnumOpenBELW = 9;

    /// <summary>ElfrReadELW opnum (MS-EVEN 3.1.4.7, even.py Opnum 10).</summary>
    public const ushort OpnumReadELW = 10;

    // ---- 3.1.4.7 ElfrReadELW read flags (even.py) ----

    /// <summary>EVENTLOG_SEQUENTIAL_READ (even.py) — read from the current position.</summary>
    public const uint SequentialRead = 0x00000001;

    /// <summary>EVENTLOG_SEEK_READ (even.py) — read from <c>RecordOffset</c>.</summary>
    public const uint SeekRead = 0x00000002;

    /// <summary>EVENTLOG_FORWARDS_READ (even.py) — oldest-to-newest order.</summary>
    public const uint ForwardsRead = 0x00000004;

    /// <summary>EVENTLOG_BACKWARDS_READ (even.py) — newest-to-oldest order.</summary>
    public const uint BackwardsRead = 0x00000008;

    /// <summary>
    /// The default <c>readFlags</c> impacket's <c>hElfrReadELW</c> uses:
    /// <see cref="SeekRead"/> | <see cref="ForwardsRead"/> (0x6).
    /// </summary>
    public const uint DefaultReadFlags = SeekRead | ForwardsRead;

    // ---- 2.2.9 constants used in method definitions (even.py) ----

    /// <summary>MAX_STRINGS (even.py 2.2.9).</summary>
    public const uint MaxStrings = 0x00000100;

    /// <summary>MAX_SINGLE_EVENT (even.py 2.2.9).</summary>
    public const uint MaxSingleEvent = 0x0003FFFF;

    /// <summary>
    /// MAX_BATCH_BUFF (even.py 2.2.9) — the default <c>numberOfBytesToRead</c> for
    /// <c>hElfrReadELW</c> (0x7FFFF).
    /// </summary>
    public const uint MaxBatchBuff = 0x0007FFFF;

    /// <summary>Length of an IELF_HANDLE event-log context handle, in bytes (even.py IELF_HANDLE = 20s).</summary>
    public const int HandleLength = 20;

    /// <summary>
    /// Builds the ElfrOpenELW request body (Opnum 7). Port of impacket
    /// <c>even.hElfrOpenELW</c> (the <c>ElfrOpenELW</c> NDRCALL): opens a live log for
    /// reading. <c>UNCServerName</c> is a top-level unique <c>LPWSTR</c> (always NULL, as
    /// the helper sets it); <c>ModuleName</c> is the log name (e.g. "Security"/"System")
    /// as an <c>RPC_UNICODE_STRING</c>, <c>RegModuleName</c> another <c>RPC_UNICODE_STRING</c>
    /// (NULL by default), then the <c>MajorVersion</c>/<c>MinorVersion</c> pair the helper
    /// hard-codes to 1/1.
    /// </summary>
    public static byte[] BuildOpenELW(string moduleName, string? regModuleName = null)
    {
        var ndr = new NdrWriter();
        ndr.WriteUniqueString(null);                  // UNCServerName [in,unique] EVENTLOG_HANDLE_W (LPWSTR), NULL
        ndr.WriteRpcUnicodeStringNoNul(moduleName);   // ModuleName [in] RPC_UNICODE_STRING
        WriteUnicodeStringOrNull(ndr, regModuleName); // RegModuleName [in] RPC_UNICODE_STRING (NULL by default)
        ndr.WriteUInt32(1);                           // MajorVersion = 1
        ndr.WriteUInt32(1);                           // MinorVersion = 1
        return ndr.ToArray();
    }

    /// <summary>
    /// Builds the ElfrOpenBELW request body (Opnum 9). Port of impacket
    /// <c>even.hElfrOpenBELW</c> (the <c>ElfrOpenBELW</c> NDRCALL): opens a <b>backup</b>
    /// event-log file on the target. <c>UNCServerName</c> is the NULL top-level unique
    /// <c>LPWSTR</c>; <c>BackupFileName</c> is the server-local path as an
    /// <c>RPC_UNICODE_STRING</c>; then the 1/1 version pair.
    /// </summary>
    public static byte[] BuildOpenBELW(string backupFileName)
    {
        var ndr = new NdrWriter();
        ndr.WriteUniqueString(null);                    // UNCServerName [in,unique] LPWSTR, NULL
        ndr.WriteRpcUnicodeStringNoNul(backupFileName); // BackupFileName [in] RPC_UNICODE_STRING
        ndr.WriteUInt32(1);                             // MajorVersion = 1
        ndr.WriteUInt32(1);                             // MinorVersion = 1
        return ndr.ToArray();
    }

    /// <summary>
    /// Builds the ElfrNumberOfRecords request body (Opnum 4). Port of impacket
    /// <c>even.hElfrNumberOfRecords</c> (the <c>ElfrNumberOfRecords</c> NDRCALL): a single
    /// 20-byte IELF_HANDLE log handle (from a prior OpenELW/OpenBELW). The response carries
    /// the number of records in the log.
    /// </summary>
    public static byte[] BuildNumberOfRecords(byte[] logHandle)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(logHandle); // LogHandle [in] IELF_HANDLE (20 bytes)
        return ndr.ToArray();
    }

    /// <summary>
    /// Builds the ElfrOldestRecord request body (Opnum 5). Port of impacket
    /// <c>even.hElfrOldestRecordNumber</c> (the <c>ElfrOldestRecord</c> NDRCALL): a single
    /// 20-byte IELF_HANDLE log handle. The response carries the absolute record number of
    /// the oldest record still in the log — the floor for a subsequent seek-read.
    /// </summary>
    public static byte[] BuildOldestRecordNumber(byte[] logHandle)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(logHandle); // LogHandle [in] IELF_HANDLE (20 bytes)
        return ndr.ToArray();
    }

    /// <summary>
    /// Builds the ElfrReadELW request body (Opnum 10). Port of impacket
    /// <c>even.hElfrReadELW</c> (the <c>ElfrReadELW</c> NDRCALL): the IELF_HANDLE log handle
    /// followed by three DWORDs — <c>ReadFlags</c> (default <see cref="DefaultReadFlags"/>,
    /// seek + forwards), <c>RecordOffset</c> (the record to start at, default 0), and
    /// <c>NumberOfBytesToRead</c> (default <see cref="MaxBatchBuff"/>). The response returns
    /// a buffer of packed EVENTLOGRECORDs.
    /// </summary>
    public static byte[] BuildReadELW(
        byte[] logHandle,
        uint readFlags = DefaultReadFlags,
        uint recordOffset = 0,
        uint numberOfBytesToRead = MaxBatchBuff)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(logHandle);     // LogHandle [in] IELF_HANDLE (20 bytes)
        ndr.WriteUInt32(readFlags);            // ReadFlags
        ndr.WriteUInt32(recordOffset);         // RecordOffset
        ndr.WriteUInt32(numberOfBytesToRead);  // NumberOfBytesToRead
        return ndr.ToArray();
    }

    /// <summary>
    /// Writes an <c>RPC_UNICODE_STRING</c> argument, or its NULL form when
    /// <paramref name="value"/> is null. impacket emits a NULL
    /// <c>RPC_UNICODE_STRING</c> as Length=0, MaximumLength=0, Buffer referent=0 (the form
    /// <c>hElfrOpenELW</c>'s default <c>RegModuleName = NULL</c> produces); a non-null value
    /// is the no-NUL counted buffer form used by the other string arguments.
    /// </summary>
    private static void WriteUnicodeStringOrNull(NdrWriter ndr, string? value)
    {
        if (value is null)
        {
            ndr.WriteUInt16(0);        // Length = 0
            ndr.WriteUInt16(0);        // MaximumLength = 0
            ndr.WriteReferent(false);  // Buffer pointer = NULL
            return;
        }

        ndr.WriteRpcUnicodeStringNoNul(value);
    }
}
