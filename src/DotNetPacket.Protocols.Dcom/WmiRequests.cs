using System.Text;
using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// WMI ORPC request builders (MS-WMI): IWbemLevel1Login::NTLMLogin (opnum 6), IWbemServices::ExecQuery
/// (opnum 20) and IWbemServices::GetObject (opnum 6). Each is a DCOM ORPC call: the stub begins with
/// ORPCTHIS (flags=0 on an ordinary call) and the DCERPC request carries the target interface's IPID
/// as its object UUID (see <see cref="DcerpcPipe"/>.Call with an objectUuid). Port of impacket
/// <c>dcom.wmi.IWbemLevel1Login_NTLMLogin</c> / <c>IWbemServices_ExecQuery</c> / <c>_GetObject</c>.
///
/// NDR referent ids are emitted as clean sequential Windows-style values (0x00020000, +4) and
/// alignment padding as 0x00, where impacket emits uninitialized referent low words and 0xBF/0xCC
/// filler — the same divergences documented across the rest of the NDR surface (docs/WIRE_DIFF.md).
/// </summary>
public static class WmiRequests
{
    public const uint FirstReferent = 0x00020000;

    /// <summary>IWbemLevel1Login::NTLMLogin (opnum 6): ORPCTHIS + wszNetworkResource (the namespace,
    /// e.g. //./root/cimv2) + NULL wszPreferredLocale + lFlags + NULL pCtx.</summary>
    public static byte[] BuildNtlmLogin(string networkResource, OrpcThis? orpcThis = null)
    {
        orpcThis ??= new OrpcThis { Flags = 0 };
        var w = new ByteWriter(ByteOrder.Little);
        orpcThis.PackInto(w);
        WriteLpwstr(w, FirstReferent, networkResource);  // wszNetworkResource
        AlignTo4(w);
        w.WriteUInt32(0); // wszPreferredLocale (NULL)
        w.WriteUInt32(0); // lFlags
        w.WriteUInt32(0); // pCtx (NULL)
        return w.ToArray();
    }

    /// <summary>IWbemServices::ExecQuery (opnum 20): ORPCTHIS + strQueryLanguage (WQL) + strQuery +
    /// lFlags + NULL pCtx.</summary>
    public static byte[] BuildExecQuery(string query, int flags = 0, OrpcThis? orpcThis = null)
    {
        orpcThis ??= new OrpcThis { Flags = 0 };
        var w = new ByteWriter(ByteOrder.Little);
        orpcThis.PackInto(w);
        WriteBstr(w, FirstReferent, WmiConstants.Wql);       // strQueryLanguage
        WriteBstr(w, FirstReferent + 4, query);              // strQuery
        AlignTo4(w);
        w.WriteInt32(flags); // lFlags
        w.WriteUInt32(0);    // pCtx (NULL)
        return w.ToArray();
    }

    /// <summary>IWbemServices::GetObject (opnum 6): ORPCTHIS + strObjectPath (e.g. Win32_Process) +
    /// lFlags + NULL pCtx + NULL ppObject + NULL ppCallResult.</summary>
    public static byte[] BuildGetObject(string objectPath, int flags = 0, OrpcThis? orpcThis = null)
    {
        orpcThis ??= new OrpcThis { Flags = 0 };
        var w = new ByteWriter(ByteOrder.Little);
        orpcThis.PackInto(w);
        WriteBstr(w, FirstReferent, objectPath); // strObjectPath
        AlignTo4(w);
        w.WriteInt32(flags); // lFlags
        w.WriteUInt32(0);    // pCtx (NULL)
        return w.ToArray();
    }

    /// <summary>Parses an NTLMLogin / GetObject style ORPC response: ORPCTHAT + ppNamespace/ppObject
    /// (MInterfacePointer: referent + MaxCount + ulCntData + abData = OBJREF) + HRESULT.</summary>
    public static ObjRef? ParseReturnedInterface(byte[] stub)
    {
        var r = new ByteReader(stub, ByteOrder.Little);
        OrpcThat.Parse(r);
        uint referent = r.ReadUInt32();
        if (referent == 0)
        {
            return null;
        }

        r.ReadUInt32(); // conformant MaxCount
        uint ulCntData = r.ReadUInt32();
        byte[] abData = r.ReadBytes((int)ulCntData);
        return ObjRef.Parse(new ByteReader(abData, ByteOrder.Little));
    }

    /// <summary>LPWSTR: unique-pointer referent then a conformant-varying wide string
    /// (MaxCount, Offset, ActualCount, chars incl. NUL).</summary>
    public static void WriteLpwstr(ByteWriter w, uint referent, string value)
    {
        string z = value.EndsWith('\0') ? value : value + '\0';
        w.WriteUInt32(referent);
        w.WriteUInt32((uint)z.Length);   // MaxCount
        w.WriteUInt32(0);                // Offset
        w.WriteUInt32((uint)z.Length);   // ActualCount
        w.WriteBytes(Encoding.Unicode.GetBytes(z));
    }

    /// <summary>BSTR / FLAGGED_WORD_BLOB (MS-OAUT 2.2.26): unique-pointer referent then
    /// MaxCount (wchar count), cBytes (byte count), clSize (wchar count), chars incl. NUL.</summary>
    public static void WriteBstr(ByteWriter w, uint referent, string value)
    {
        string z = value.EndsWith('\0') ? value : value + '\0';
        byte[] chars = Encoding.Unicode.GetBytes(z);
        w.WriteUInt32(referent);
        w.WriteUInt32((uint)z.Length);        // MaxCount (wchars)
        w.WriteUInt32((uint)chars.Length);    // cBytes
        w.WriteUInt32((uint)z.Length);        // clSize (wchars)
        w.WriteBytes(chars);
    }

    private static void AlignTo4(ByteWriter w)
    {
        int pad = (4 - (w.Length % 4)) % 4;
        for (int i = 0; i < pad; i++)
        {
            w.WriteByte(0x00); // Windows-style alignment pad (impacket emits 0xBF/0xCC filler)
        }
    }
}
