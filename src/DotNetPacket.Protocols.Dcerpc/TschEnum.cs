using System.Text;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Task Scheduler (ITaskSchedulerService, MS-TSCH) <b>read / recon</b> request builders — the
/// scheduled-task enumeration path, the read cousin of the repo's atexec (see <see cref="Tsch"/>).
/// Port of the <c>hSchRpc*</c> enumeration helpers in impacket's <c>impacket/dcerpc/v5/tsch.py</c>:
/// <c>hSchRpcEnumFolders</c>, <c>hSchRpcEnumTasks</c> and <c>hSchRpcRetrieveTask</c>. These build only
/// the REQUEST (IN) PDU bodies — the same bytes a client puts on the wire to walk a host's task tree
/// (folders, then tasks, then each task's XML definition). Windows-only on the wire: Samba does not
/// implement this service.
///
/// <para>Faithful, lab-first: structures and field order mirror impacket exactly. The only byte-level
/// divergence is the one the repo documents everywhere — NDR alignment pad is zero-filled here, where
/// impacket leaves its heap fill (0xAB / 0xBF). That is a Python/impacket fingerprint a real client
/// does not reproduce; the protocol bytes are otherwise identical. See docs/WIRE_DIFF.md and the KAT
/// in tests/DotNetPacket.Core.Tests/TschEnumTests.cs.</para>
/// </summary>
public static class TschEnum
{
    // Opnums are taken verbatim from the impacket NDRCALL structs' `opnum` attribute
    // (impacket/dcerpc/v5/tsch.py), not guessed.
    private const ushort OpnumRetrieveTask = 2;   // SchRpcRetrieveTask.opnum = 2
    private const ushort OpnumEnumFolders = 6;    // SchRpcEnumFolders.opnum  = 6
    private const ushort OpnumEnumTasks = 7;      // SchRpcEnumTasks.opnum    = 7

    /// <summary>TASK_ENUM_HIDDEN (tsch.py: <c>TASK_ENUM_HIDDEN = 1</c>): include hidden tasks/folders.</summary>
    public const uint TaskEnumHidden = 1;

    /// <summary>The impacket default <c>cRequested</c> — "give me as many entries as you have".</summary>
    public const uint RequestAll = 0xffffffff;

    /// <summary>
    /// SchRpcEnumFolders request body (opnum 6). Port of <c>hSchRpcEnumFolders</c>
    /// (impacket/dcerpc/v5/tsch.py): struct <c>SchRpcEnumFolders</c> =
    /// path (WSTR), flags (DWORD), startIndex (DWORD), cRequested (DWORD).
    /// Defaults match impacket: flags=TASK_ENUM_HIDDEN, startIndex=0, cRequested=0xffffffff.
    /// </summary>
    /// <param name="path">Folder path to enumerate under, e.g. <c>\</c> for the root.</param>
    public static byte[] EncodeEnumFolders(string path, uint flags = TaskEnumHidden, uint startIndex = 0, uint cRequested = RequestAll)
    {
        var ndr = new NdrWriter();
        WriteWstrNullTerminated(ndr, path); // impacket: checkNullString(path)
        ndr.WriteUInt32(flags);
        ndr.WriteUInt32(startIndex);
        ndr.WriteUInt32(cRequested);
        return ndr.ToArray();
    }

    /// <summary>
    /// SchRpcEnumTasks request body (opnum 7). Port of <c>hSchRpcEnumTasks</c>
    /// (impacket/dcerpc/v5/tsch.py): struct <c>SchRpcEnumTasks</c> =
    /// path (WSTR), flags (DWORD), startIndex (DWORD), cRequested (DWORD).
    /// Byte-identical layout to <see cref="EncodeEnumFolders"/>; defaults match impacket.
    /// </summary>
    /// <param name="path">Folder path whose tasks to list, e.g. <c>\</c> or <c>\DotNetPacketLab</c>.</param>
    public static byte[] EncodeEnumTasks(string path, uint flags = TaskEnumHidden, uint startIndex = 0, uint cRequested = RequestAll)
    {
        var ndr = new NdrWriter();
        WriteWstrNullTerminated(ndr, path); // impacket: checkNullString(path)
        ndr.WriteUInt32(flags);
        ndr.WriteUInt32(startIndex);
        ndr.WriteUInt32(cRequested);
        return ndr.ToArray();
    }

    /// <summary>
    /// SchRpcRetrieveTask request body (opnum 2). Port of <c>hSchRpcRetrieveTask</c>
    /// (impacket/dcerpc/v5/tsch.py): struct <c>SchRpcRetrieveTask</c> =
    /// path (WSTR), lpcwszLanguagesBuffer (WSTR), pulNumLanguages (DWORD).
    ///
    /// <para>impacket's helper defaults are <c>lpcwszLanguagesBuffer='\x00'</c> (an empty,
    /// NUL-terminated languages string — note it is passed verbatim, NOT through
    /// <c>checkNullString</c>) and <c>pulNumLanguages=0</c>. The server replies with the task's
    /// XML definition.</para>
    /// </summary>
    /// <param name="path">Full task path to retrieve, e.g. <c>\DotNetPacketLab</c>.</param>
    /// <param name="languagesBuffer">The <c>lpcwszLanguagesBuffer</c> WSTR, verbatim (impacket default <c>"\0"</c>).</param>
    /// <param name="numLanguages">pulNumLanguages (impacket default 0).</param>
    public static byte[] EncodeRetrieveTask(string path, string languagesBuffer = "\0", uint numLanguages = 0)
    {
        var ndr = new NdrWriter();
        WriteWstrNullTerminated(ndr, path);     // impacket: checkNullString(path) -> appends a NUL
        WriteWstrVerbatim(ndr, languagesBuffer); // impacket: value used as-is (already NUL-terminated)
        ndr.WriteUInt32(numLanguages);
        return ndr.ToArray();
    }

    // A WSTR ([ref] conformant-varying wide string) whose value impacket runs through
    // checkNullString(path): the trailing NUL is appended, then the whole string is marshalled with
    // the NUL counted. This is exactly NdrWriter.WriteConformantVaryingString, which appends the NUL.
    private static void WriteWstrNullTerminated(NdrWriter ndr, string path) =>
        ndr.WriteConformantVaryingString(path);

    // A WSTR whose value impacket marshals verbatim (no checkNullString), e.g.
    // lpcwszLanguagesBuffer='\x00'. The caller supplies the terminator; we must NOT append another,
    // so we marshal the raw conformant-varying array ourselves (MaxCount/Offset/ActualCount + chars),
    // then zero-fill the 4-byte alignment pad (impacket leaves 0xAB/0xBF heap fill — a documented diff).
    private static void WriteWstrVerbatim(NdrWriter ndr, string value)
    {
        uint count = (uint)value.Length;
        ndr.WriteUInt32(count); // MaxCount
        ndr.WriteUInt32(0);     // Offset
        ndr.WriteUInt32(count); // ActualCount
        ndr.WriteBytes(Encoding.Unicode.GetBytes(value));
        ndr.Align(4);
    }
}
