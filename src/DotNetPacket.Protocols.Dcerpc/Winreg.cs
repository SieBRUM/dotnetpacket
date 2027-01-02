namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Minimal winreg / Remote Registry client (MS-RRP). Port of the share of
/// impacket's <c>dcerpc.v5.rrp</c> used by <c>reg.py</c> recon: connect to the
/// remote HKLM hive, read its version, and open a key. The pipe must already be
/// bound to the winreg interface. Byte layout verified against impacket.
/// </summary>
/// <remarks>
/// Covers OpenHKLM/GetVersion/OpenKey/CloseKey plus value reads (QueryValue and
/// EnumValue), key metadata (BaseRegQueryInfoKey), and the reg.py write/save path:
/// BaseRegCreateKey, BaseRegSetValue, BaseRegDeleteKey, BaseRegDeleteValue, and
/// BaseRegSaveKey (the hive-exfil mechanism secretsdump/regsecrets use).
/// </remarks>
public static class Winreg
{
    private const ushort OpnumOpenLocalMachine = 2;   // OpenHKLM
    private const ushort OpnumBaseRegCloseKey = 5;
    private const ushort OpnumBaseRegCreateKey = 6;
    private const ushort OpnumBaseRegDeleteKey = 7;
    private const ushort OpnumBaseRegDeleteValue = 8;
    private const ushort OpnumBaseRegEnumKey = 9;
    private const ushort OpnumBaseRegEnumValue = 10;
    private const ushort OpnumBaseRegOpenKey = 15;
    private const ushort OpnumBaseRegQueryInfoKey = 16;
    private const ushort OpnumBaseRegQueryValue = 17;
    private const ushort OpnumBaseRegSaveKey = 20;
    private const ushort OpnumBaseRegSetValue = 22;
    private const ushort OpnumBaseRegGetVersion = 26;

    private const uint MaximumAllowed = 0x02000000;
    private const uint ErrorMoreData = 0x000000EA;
    private const uint ErrorNoMoreItems = 0x00000103;

    // REG_* value types (MS-RRP 2.2.9 / winnt.h) used by SetValue.
    public const uint RegSz = 1;
    public const uint RegExpandSz = 2;
    public const uint RegBinary = 3;
    public const uint RegDword = 4;
    public const uint RegMultiSz = 7;
    public const uint RegQword = 11;

    // dwOptions / disposition (MS-RRP 3.1.5.7). REG_OPTION_NON_VOLATILE is 0 — what a real
    // Windows "reg add" sends for a persistent key; impacket hBaseRegCreateKey defaults to
    // 0x00000001 (REG_OPTION_VOLATILE), so sending 0 is both realistic and divergent (see WIRE_DIFF).
    private const uint RegOptionNonVolatile = 0x00000000;
    private const uint RegCreatedNewKey = 0x00000001;

    /// <summary>A registry value read: its REG_* type, raw data, and the call's return code.</summary>
    /// <summary>
    /// A parsed MS-RRP BaseRegQueryInfoKey result: a key's metadata. <see cref="LastWriteTime"/> is a
    /// Windows FILETIME (100-ns ticks since 1601); 0 when the server reports none (e.g. Samba).
    /// </summary>
    public sealed record RegKeyInfo(
        string ClassName,
        uint SubKeys,
        uint MaxSubKeyLen,
        uint MaxClassLen,
        uint Values,
        uint MaxValueNameLen,
        uint MaxValueLen,
        uint SecurityDescriptorSize,
        long LastWriteTime,
        uint Status)
    {
        public bool Success => Status == 0;

        /// <summary>The last-write FILETIME as UTC, or null when the server reports 0.</summary>
        public DateTime? LastWriteUtc => LastWriteTime == 0 ? null : DateTime.FromFileTimeUtc(LastWriteTime);
    }

    public sealed record RegValue(uint Type, byte[] Data, uint ReturnCode)
    {
        public bool Success => ReturnCode == 0;

        /// <summary>The data as a string when the type is REG_SZ/EXPAND_SZ (1/2); otherwise a hex dump.</summary>
        public string AsText => Type is 1 or 2
            ? System.Text.Encoding.Unicode.GetString(Data).TrimEnd('\0')
            : Convert.ToHexString(Data);

        /// <summary>The REG_* type as a readable name (MS-RRP 2.2.9 / winnt.h).</summary>
        public string TypeName => Type switch
        {
            0 => "REG_NONE",
            1 => "REG_SZ",
            2 => "REG_EXPAND_SZ",
            3 => "REG_BINARY",
            4 => "REG_DWORD",
            7 => "REG_MULTI_SZ",
            11 => "REG_QWORD",
            _ => $"0x{Type:X}",
        };
    }

    /// <summary>OpenLocalMachine / OpenHKLM (opnum 2): open the remote HKEY_LOCAL_MACHINE hive.</summary>
    public static ScHandleResult OpenHklm(DcerpcPipe pipe, uint desiredAccess = MaximumAllowed)
    {
        var ndr = new NdrWriter();
        ndr.WriteReferent(false);        // ServerName (unique ptr to USHORT, NULL)
        ndr.WriteUInt32(desiredAccess);  // samDesired
        byte[] stub = pipe.Call(OpnumOpenLocalMachine, ndr.ToArray());

        var reader = new NdrReader(stub);
        byte[] handle = reader.ReadContextHandle();
        return new ScHandleResult(handle, reader.ReadUInt32());
    }

    /// <summary>BaseRegGetVersion (opnum 26): the registry interface version of the key's hive.</summary>
    public static (uint Version, uint ReturnCode) GetVersion(DcerpcPipe pipe, byte[] hKey)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(hKey);
        byte[] stub = pipe.Call(OpnumBaseRegGetVersion, ndr.ToArray());

        var reader = new NdrReader(stub);
        uint version = reader.ReadUInt32();
        uint status = reader.ReadUInt32();
        return (version, status);
    }

    /// <summary>BaseRegOpenKey (opnum 15): open a subkey by name and get a key handle.</summary>
    public static ScHandleResult OpenKey(DcerpcPipe pipe, byte[] hKey, string subKey, uint desiredAccess = MaximumAllowed)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(hKey);
        ndr.WriteRrpUnicodeString(subKey);
        ndr.WriteUInt32(0);              // dwOptions = REG_OPTION_NON_VOLATILE (what Windows sends)
        ndr.WriteUInt32(desiredAccess);  // samDesired
        byte[] stub = pipe.Call(OpnumBaseRegOpenKey, ndr.ToArray());

        var reader = new NdrReader(stub);
        byte[] handle = reader.ReadContextHandle();
        return new ScHandleResult(handle, reader.ReadUInt32());
    }

    /// <summary>
    /// BaseRegQueryInfoKey (opnum 16): read an open key's metadata — subkey/value counts, the
    /// longest subkey/value name lengths, the security-descriptor size and the last-write time.
    /// Port of impacket's <c>hBaseRegQueryInfoKey</c>; the request's lpClassIn is a one-NUL
    /// RRP_UNICODE_STRING exactly as impacket sends it. (impacket's own client-side parse trips on
    /// a server that returns a NULL class buffer — e.g. standalone Samba — but the server reply is
    /// valid MS-RRP; this parser follows the spec and tolerates the NULL class.)
    /// </summary>
    public static RegKeyInfo QueryInfoKey(DcerpcPipe pipe, byte[] hKey)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(hKey);              // hKey [in]
        // lpClassIn [in,out]: RRP_UNICODE_STRING with a large MaximumLength so the
        // server has room for the class output.  impacket's hBaseRegQueryInfoKey sets
        // MaximumLength=1024, MaximumCount=512.  The actual input is a single NUL
        // character (Length=2, ActualCount=1).  Windows returns ERROR_INVALID_PARAMETER
        // (0x57) when MaximumLength is too small or the buffer pointer is NULL.
        ndr.WriteUInt16(2);          // Length  (1 NUL char * 2 bytes)
        ndr.WriteUInt16(1024);       // MaximumLength (output buffer capacity)
        ndr.WriteReferent(true);     // non-NULL Buffer pointer
        ndr.WriteUInt32(512);        // MaxCount = 512 characters (1024 bytes)
        ndr.WriteUInt32(0);          // Offset
        ndr.WriteUInt32(1);          // ActualCount = 1 character
        ndr.WriteUInt16(0);          // one NUL char (UTF-16LE)
        return ParseQueryInfoKey(pipe.Call(OpnumBaseRegQueryInfoKey, ndr.ToArray()));
    }

    /// <summary>
    /// Parses a BaseRegQueryInfoKey response: lpClassOut (RRP_UNICODE_STRING = Length/MaxLength +
    /// Buffer pointer, with the class string deferred when the pointer is non-NULL), then seven
    /// DWORD counters, the FILETIME last-write time (two DWORDs, not an 8-aligned hyper), and the
    /// ErrorCode. Exposed for tests / offline analysis.
    /// </summary>
    public static RegKeyInfo ParseQueryInfoKey(byte[] stub)
    {
        var reader = new NdrReader(stub);
        reader.ReadUInt16();                        // lpClassOut.Length (bytes)
        reader.ReadUInt16();                        // lpClassOut.MaximumLength (bytes)
        uint classRef = reader.ReadReferent();      // lpClassOut.Buffer pointer
        string className = classRef != 0 ? reader.ReadConformantVaryingString() : string.Empty;

        uint subKeys = reader.ReadUInt32();
        uint maxSubKeyLen = reader.ReadUInt32();
        uint maxClassLen = reader.ReadUInt32();
        uint values = reader.ReadUInt32();
        uint maxValueNameLen = reader.ReadUInt32();
        uint maxValueLen = reader.ReadUInt32();
        uint securityDescriptorSize = reader.ReadUInt32();
        uint lastWriteLow = reader.ReadUInt32();    // FILETIME.dwLowDateTime
        uint lastWriteHigh = reader.ReadUInt32();   // FILETIME.dwHighDateTime
        uint status = reader.ReadUInt32();          // ErrorCode

        long lastWrite = ((long)lastWriteHigh << 32) | lastWriteLow;
        return new RegKeyInfo(
            className, subKeys, maxSubKeyLen, maxClassLen, values,
            maxValueNameLen, maxValueLen, securityDescriptorSize, lastWrite, status);
    }

    /// <summary>
    /// BaseRegQueryValue (opnum 17): read a named value under an open key (the reg.py
    /// value read). Uses two-call sizing like reg.exe — a first call with a zero-length
    /// data buffer returns ERROR_MORE_DATA and the required size, then it re-queries with
    /// a buffer of that size (rather than impacket's fixed pre-allocation).
    /// </summary>
    public static RegValue QueryValue(DcerpcPipe pipe, byte[] hKey, string valueName)
    {
        // Start with a modest buffer; grow to the exact size if the server says so.
        (uint type, byte[] data, uint needed, uint ret) = QueryValueCall(pipe, hKey, valueName, 512);
        if (ret == ErrorMoreData && needed > 0)
        {
            (type, data, _, ret) = QueryValueCall(pipe, hKey, valueName, needed);
        }

        return new RegValue(type, data, ret);
    }

    private static (uint Type, byte[] Data, uint Needed, uint ReturnCode) QueryValueCall(
        DcerpcPipe pipe, byte[] hKey, string valueName, uint bufferSize)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(hKey);          // hKey [in]
        ndr.WriteRrpUnicodeString(valueName);  // lpValueName (NUL-counted RRP string)
        ndr.WriteReferent(true);               // lpType [in,out,unique]
        ndr.WriteUInt32(0);
        ndr.WriteReferent(true);               // lpData [in,out,unique] conformant-varying byte array
        ndr.WriteUInt32(bufferSize);           //   MaxCount
        ndr.WriteUInt32(0);                    //   Offset
        ndr.WriteUInt32(bufferSize);           //   ActualCount
        ndr.WriteBytes(new byte[bufferSize]);
        ndr.Align(4);
        ndr.WriteReferent(true);               // lpcbData [in,out,unique]
        ndr.WriteUInt32(bufferSize);
        ndr.WriteReferent(true);               // lpcbLen [in,out,unique]
        ndr.WriteUInt32(bufferSize);
        return ParseQueryValueResponse(pipe.Call(OpnumBaseRegQueryValue, ndr.ToArray()));
    }

    /// <summary>
    /// Parses a BaseRegQueryValue response: lpType, the lpData conformant-varying byte
    /// array, lpcbData (bytes needed/returned), lpcbLen, and the return code. Exposed
    /// for tests / offline analysis.
    /// </summary>
    public static (uint Type, byte[] Data, uint Needed, uint ReturnCode) ParseQueryValueResponse(byte[] stub)
    {
        var reader = new NdrReader(stub);
        uint type = reader.ReadReferent() != 0 ? reader.ReadUInt32() : 0;

        byte[] data = Array.Empty<byte>();
        if (reader.ReadReferent() != 0)
        {
            reader.ReadUInt32();                 // MaxCount
            reader.ReadUInt32();                 // Offset
            uint actual = reader.ReadUInt32();   // ActualCount
            data = reader.ReadBytes((int)actual);
            reader.Align(4);
        }

        uint needed = reader.ReadReferent() != 0 ? reader.ReadUInt32() : 0; // lpcbData (bytes needed/returned)
        if (reader.ReadReferent() != 0)
        {
            reader.ReadUInt32();                 // lpcbLen
        }

        uint returnCode = reader.ReadUInt32();
        return (type, data, needed, returnCode);
    }

    /// <summary>A named registry value returned by value enumeration.</summary>
    public sealed record RegNamedValue(string Name, uint Type, byte[] Data)
    {
        public string TypeName => new RegValue(Type, Data, 0).TypeName;

        public string AsText => new RegValue(Type, Data, 0).AsText;
    }

    /// <summary>
    /// BaseRegEnumValue (opnum 10): enumerate all values under an open key (the reg.py
    /// "list a key's values" recon). Calls the op with an increasing index until the
    /// server returns ERROR_NO_MORE_ITEMS. The request pre-allocates both an empty
    /// value-name buffer (the server fills it) and a data buffer, re-querying larger on
    /// ERROR_MORE_DATA — the same sizing dance as BaseRegQueryValue.
    /// </summary>
    public static IReadOnlyList<RegNamedValue> EnumerateValues(DcerpcPipe pipe, byte[] hKey)
    {
        var result = new List<RegNamedValue>();
        for (uint index = 0; ; index++)
        {
            (RegNamedValue? value, uint needed, uint ret) = EnumValueCall(pipe, hKey, index, 256);
            if (ret == ErrorMoreData && needed > 0)
            {
                (value, _, ret) = EnumValueCall(pipe, hKey, index, needed);
            }

            if (ret == ErrorNoMoreItems || value is null)
            {
                break;
            }

            if (ret != 0)
            {
                break;
            }

            result.Add(value);
        }

        return result;
    }

    /// <summary>
    /// BaseRegEnumKey (opnum 9): enumerate a key's subkey names (the reg.py key walk). Port of
    /// impacket's <c>hBaseRegEnumKey</c>: loop dwIndex from 0, pre-sizing lpNameIn (1024-byte buffer),
    /// until ERROR_NO_MORE_ITEMS. lpClassIn is sent empty (not impacket's 64 spaces — see WIRE_DIFF).
    /// </summary>
    public static IReadOnlyList<string> EnumerateKeys(DcerpcPipe pipe, byte[] hKey)
    {
        var result = new List<string>();
        for (uint index = 0; ; index++)
        {
            (string? name, uint ret) = EnumKeyCall(pipe, hKey, index);
            if (ret != 0 || name is null)
            {
                break; // ERROR_NO_MORE_ITEMS (0x103) or any other stop condition
            }

            result.Add(name);
        }

        return result;
    }

    private static (string? Name, uint ReturnCode) EnumKeyCall(DcerpcPipe pipe, byte[] hKey, uint index)
    {
        const uint nameMaxChars = 512;  // 1024-byte pre-allocated name buffer, like reg.exe
        const uint classMaxChars = 256; // pre-sized class buffer the server fills in

        var ndr = new NdrWriter();
        ndr.WriteContextHandle(hKey);              // hKey [in]
        ndr.WriteUInt32(index);                    // dwIndex

        // lpNameIn: empty RPC_UNICODE_STRING with a pre-sized buffer the server fills in.
        ndr.WriteUInt16(0);                        //   Length = 0
        ndr.WriteUInt16((ushort)(nameMaxChars * 2)); // MaximumLength (bytes)
        ndr.WriteReferent(true);                   //   Buffer ptr
        ndr.WriteUInt32(nameMaxChars);             //   MaxCount (chars)
        ndr.WriteUInt32(0);                        //   Offset
        ndr.WriteUInt32(0);                        //   ActualCount (empty)

        // lpClassIn [in,unique]: an EMPTY, pre-sized class string — deliberately divergent from
        // impacket (docs/WIRE_DIFF.md). impacket's hBaseRegEnumKey sends 64 literal space characters
        // as the class *input* (Length=128, 64 spaces of content) — a tool tell, since the class is an
        // OUTPUT. A real RegEnumKeyExW sends an empty class input (Length=0) with a sized buffer, exactly
        // like lpNameIn above; the server fills lpClassOut regardless. Not evasion: one protocol-valid
        // field shaped the way a real client shapes it.
        ndr.WriteReferent(true);                   //   pointer present
        ndr.WriteUInt16(0);                        //   Length = 0 (empty input, not 64 spaces)
        ndr.WriteUInt16((ushort)(classMaxChars * 2)); // MaximumLength (bytes)
        ndr.WriteReferent(true);                   //   Buffer ptr
        ndr.WriteUInt32(classMaxChars);            //   MaxCount (chars)
        ndr.WriteUInt32(0);                        //   Offset
        ndr.WriteUInt32(0);                        //   ActualCount (empty)

        ndr.WriteReferent(false);                  // lpftLastWriteTime [in,unique] = NULL
        return ParseEnumKeyResponse(pipe.Call(OpnumBaseRegEnumKey, ndr.ToArray()));
    }

    /// <summary>
    /// Parses a BaseRegEnumKey response: lpNameOut (RPC_UNICODE_STRING subkey name), the
    /// optional lpClassOut, an optional lpftLastWriteTime, and the return code. Exposed for
    /// tests / offline analysis.
    /// </summary>
    public static (string? Name, uint ReturnCode) ParseEnumKeyResponse(byte[] stub)
    {
        var reader = new NdrReader(stub);

        // lpNameOut RPC_UNICODE_STRING
        reader.ReadUInt16();                       // Length (bytes)
        reader.ReadUInt16();                       // MaximumLength
        string name = string.Empty;
        if (reader.ReadReferent() != 0)
        {
            reader.ReadUInt32();                   // MaxCount
            reader.ReadUInt32();                   // Offset
            uint actual = reader.ReadUInt32();     // ActualCount (chars)
            name = reader.ReadWideChars((int)actual).TrimEnd('\0');
            reader.Align(4);
        }

        // lplpClassOut PRPC_UNICODE_STRING [out]
        if (reader.ReadReferent() != 0)
        {
            reader.ReadUInt16();                   // Length
            reader.ReadUInt16();                   // MaximumLength
            if (reader.ReadReferent() != 0)
            {
                reader.ReadUInt32();               // MaxCount
                reader.ReadUInt32();               // Offset
                uint actual = reader.ReadUInt32(); // ActualCount
                reader.ReadWideChars((int)actual);
                reader.Align(4);
            }
        }

        // lpftLastWriteTime PFILETIME [in,out,unique]
        if (reader.ReadReferent() != 0)
        {
            reader.ReadInt64();                    // FILETIME
        }

        uint returnCode = reader.ReadUInt32();
        return (returnCode == 0 ? name : null, returnCode);
    }

    private static (RegNamedValue? Value, uint Needed, uint ReturnCode) EnumValueCall(
        DcerpcPipe pipe, byte[] hKey, uint index, uint bufferSize)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(hKey);          // hKey [in]
        ndr.WriteUInt32(index);                // dwIndex

        // lpValueNameIn: an empty RPC_UNICODE_STRING with a pre-sized buffer the server fills.
        ndr.WriteUInt16(0);                    //   Length = 0
        ndr.WriteUInt16((ushort)(bufferSize * 2)); // MaximumLength (bytes)
        ndr.WriteReferent(true);               //   Buffer ptr
        ndr.WriteUInt32(bufferSize);           //   MaxCount (chars)
        ndr.WriteUInt32(0);                    //   Offset
        ndr.WriteUInt32(0);                    //   ActualCount (empty)

        ndr.WriteReferent(true);               // lpType [in,out,unique]
        ndr.WriteUInt32(0);
        ndr.WriteReferent(true);               // lpData [in,out,unique] conformant-varying
        ndr.WriteUInt32(bufferSize);
        ndr.WriteUInt32(0);
        ndr.WriteUInt32(bufferSize);
        ndr.WriteBytes(new byte[bufferSize]);
        ndr.Align(4);
        ndr.WriteReferent(true);               // lpcbData [in,out,unique]
        ndr.WriteUInt32(bufferSize);
        ndr.WriteReferent(true);               // lpcbLen [in,out,unique]
        ndr.WriteUInt32(bufferSize);
        return ParseEnumValueResponse(pipe.Call(OpnumBaseRegEnumValue, ndr.ToArray()));
    }

    /// <summary>
    /// Parses a BaseRegEnumValue response: lpValueNameOut (RPC_UNICODE_STRING), lpType,
    /// the lpData conformant-varying byte array, lpcbData, lpcbLen, and the return code.
    /// Exposed for tests / offline analysis.
    /// </summary>
    public static (RegNamedValue? Value, uint Needed, uint ReturnCode) ParseEnumValueResponse(byte[] stub)
    {
        var reader = new NdrReader(stub);

        // lpValueNameOut RPC_UNICODE_STRING
        reader.ReadUInt16();                   // Length (bytes)
        reader.ReadUInt16();                   // MaximumLength
        string name = string.Empty;
        if (reader.ReadReferent() != 0)
        {
            reader.ReadUInt32();               // MaxCount
            reader.ReadUInt32();               // Offset
            uint actual = reader.ReadUInt32(); // ActualCount (chars)
            name = reader.ReadWideChars((int)actual).TrimEnd('\0');
            reader.Align(4);
        }

        uint type = reader.ReadReferent() != 0 ? reader.ReadUInt32() : 0;

        byte[] data = Array.Empty<byte>();
        if (reader.ReadReferent() != 0)
        {
            reader.ReadUInt32();               // MaxCount
            reader.ReadUInt32();               // Offset
            uint actual = reader.ReadUInt32(); // ActualCount
            data = reader.ReadBytes((int)actual);
            reader.Align(4);
        }

        uint needed = reader.ReadReferent() != 0 ? reader.ReadUInt32() : 0; // lpcbData
        if (reader.ReadReferent() != 0)
        {
            reader.ReadUInt32();               // lpcbLen
        }

        uint returnCode = reader.ReadUInt32();
        RegNamedValue? value = returnCode == 0 ? new RegNamedValue(name, type, data) : null;
        return (value, needed, returnCode);
    }

    /// <summary>BaseRegCloseKey (opnum 5): release a key handle.</summary>
    public static uint CloseKey(DcerpcPipe pipe, byte[] hKey)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(hKey);
        byte[] stub = pipe.Call(OpnumBaseRegCloseKey, ndr.ToArray());

        var reader = new NdrReader(stub);
        reader.ReadContextHandle();
        return reader.ReadUInt32();
    }

    /// <summary>
    /// BaseRegCreateKey (opnum 6): create or open a subkey under an open key (the reg.py
    /// "add key" write). Port of impacket <c>hBaseRegCreateKey</c>, with one deliberate,
    /// Windows-matching divergence: <c>dwOptions = REG_OPTION_NON_VOLATILE (0)</c> — what a real
    /// <c>reg add</c> sends for a persistent key — rather than impacket's <c>0x00000001</c>
    /// (REG_OPTION_VOLATILE). lpClass is an empty NULL-buffer string and lpSecurityAttributes
    /// carries a NULL security descriptor, exactly as reg.py does. Lab-only (write).
    /// </summary>
    public static ScHandleResult CreateKey(DcerpcPipe pipe, byte[] hKey, string subKey, uint desiredAccess = MaximumAllowed)
    {
        var reader = new NdrReader(pipe.Call(OpnumBaseRegCreateKey, BuildCreateKey(hKey, subKey, desiredAccess)));
        byte[] handle = reader.ReadContextHandle();
        // lpdwDisposition [out]
        if (reader.ReadReferent() != 0)
        {
            reader.ReadUInt32();
        }

        return new ScHandleResult(handle, reader.ReadUInt32());
    }

    /// <summary>
    /// BaseRegSetValue (opnum 22): write a named value under an open key (the reg.py "add value").
    /// Port of impacket <c>hBaseRegSetValue</c>; <paramref name="data"/> is the already-packed
    /// REG_* payload (see <see cref="PackSz"/> / <see cref="PackDword"/>). Lab-only (write).
    /// </summary>
    public static uint SetValue(DcerpcPipe pipe, byte[] hKey, string valueName, uint type, byte[] data)
    {
        var reader = new NdrReader(pipe.Call(OpnumBaseRegSetValue, BuildSetValue(hKey, valueName, type, data)));
        return reader.ReadUInt32();
    }

    /// <summary>BaseRegDeleteKey (opnum 7): delete a subkey (reg.py delete). Lab-only (write).</summary>
    public static uint DeleteKey(DcerpcPipe pipe, byte[] hKey, string subKey)
        => new NdrReader(pipe.Call(OpnumBaseRegDeleteKey, BuildDeleteKey(hKey, subKey))).ReadUInt32();

    /// <summary>BaseRegDeleteValue (opnum 8): delete a named value (reg.py delete). Lab-only (write).</summary>
    public static uint DeleteValue(DcerpcPipe pipe, byte[] hKey, string valueName)
        => new NdrReader(pipe.Call(OpnumBaseRegDeleteValue, BuildDeleteValue(hKey, valueName))).ReadUInt32();

    /// <summary>
    /// BaseRegSaveKey (opnum 20): save an open key's hive to a file on the server (the exact
    /// mechanism secretsdump/regsecrets use to exfiltrate SAM/SECURITY/SYSTEM). Port of impacket
    /// <c>hBaseRegSaveKey</c> with a NULL pSecurityAttributes. High detection value. Lab-only (write).
    /// </summary>
    public static uint SaveKey(DcerpcPipe pipe, byte[] hKey, string fileName)
        => new NdrReader(pipe.Call(OpnumBaseRegSaveKey, BuildSaveKey(hKey, fileName))).ReadUInt32();

    /// <summary>Builds the BaseRegCreateKey (opnum 6) request stub. Exposed for tests / offline analysis.</summary>
    public static byte[] BuildCreateKey(byte[] hKey, string subKey, uint desiredAccess = MaximumAllowed)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(hKey);          // hKey [in]
        ndr.WriteRrpUnicodeString(subKey);     // lpSubKey
        WriteNullRrpUnicodeString(ndr);        // lpClass (empty, NULL buffer)
        ndr.WriteUInt32(RegOptionNonVolatile); // dwOptions (0 = NON_VOLATILE; Windows-matching)
        ndr.WriteUInt32(desiredAccess);        // samDesired
        WriteNullSecurityAttributes(ndr);      // lpSecurityAttributes (present ptr, NULL descriptor)
        ndr.WriteReferent(true);               // lpdwDisposition [in,out,unique]
        ndr.WriteUInt32(RegCreatedNewKey);
        return ndr.ToArray();
    }

    /// <summary>Builds the BaseRegSetValue (opnum 22) request stub. Exposed for tests / offline analysis.</summary>
    public static byte[] BuildSetValue(byte[] hKey, string valueName, uint type, byte[] data)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(hKey);          // hKey [in]
        ndr.WriteRrpUnicodeString(valueName);  // lpValueName
        ndr.WriteUInt32(type);                 // dwType
        ndr.WriteUInt32((uint)data.Length);    // lpData conformant array: MaxCount
        ndr.WriteBytes(data);                  //   raw packed bytes
        ndr.Align(4);
        ndr.WriteUInt32((uint)data.Length);    // cbData
        return ndr.ToArray();
    }

    /// <summary>Builds the BaseRegDeleteKey (opnum 7) request stub. Exposed for tests / offline analysis.</summary>
    public static byte[] BuildDeleteKey(byte[] hKey, string subKey)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(hKey);
        ndr.WriteRrpUnicodeString(subKey, trailingAlign: false); // lpSubKey is the final field
        return ndr.ToArray();
    }

    /// <summary>Builds the BaseRegDeleteValue (opnum 8) request stub. Exposed for tests / offline analysis.</summary>
    public static byte[] BuildDeleteValue(byte[] hKey, string valueName)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(hKey);
        ndr.WriteRrpUnicodeString(valueName, trailingAlign: false); // lpValueName is the final field
        return ndr.ToArray();
    }

    /// <summary>Builds the BaseRegSaveKey (opnum 20) request stub. Exposed for tests / offline analysis.</summary>
    public static byte[] BuildSaveKey(byte[] hKey, string fileName)
    {
        var ndr = new NdrWriter();
        ndr.WriteContextHandle(hKey);          // hKey [in]
        ndr.WriteRrpUnicodeString(fileName);   // lpFile
        ndr.WriteReferent(false);              // pSecurityAttributes = NULL
        return ndr.ToArray();
    }

    /// <summary>Packs a REG_SZ / REG_EXPAND_SZ value: UTF-16LE plus a terminating NUL.</summary>
    public static byte[] PackSz(string value)
    {
        byte[] body = System.Text.Encoding.Unicode.GetBytes(value);
        byte[] packed = new byte[body.Length + 2];
        Array.Copy(body, packed, body.Length);
        return packed; // trailing NUL already zeroed
    }

    /// <summary>Packs a REG_DWORD value: 4 bytes little-endian.</summary>
    public static byte[] PackDword(uint value) => BitConverter.GetBytes(value);

    /// <summary>An empty RRP_UNICODE_STRING with a NULL buffer (Length 0, MaximumLength 0, NULL ptr).</summary>
    private static void WriteNullRrpUnicodeString(NdrWriter ndr)
    {
        ndr.WriteUInt16(0);          // Length
        ndr.WriteUInt16(0);          // MaximumLength
        ndr.WriteReferent(false);    // Buffer = NULL
    }

    /// <summary>
    /// A present PRPC_SECURITY_ATTRIBUTES whose descriptor is NULL: referent, nLength 0,
    /// RPC_SECURITY_DESCRIPTOR{ lpSecurityDescriptor=NULL, cbIn 0, cbOut 0 }, bInheritHandle 0,
    /// then Align(4). impacket pads that trailing byte with 0xAAAAAA; we emit 0x00 (see WIRE_DIFF).
    /// </summary>
    private static void WriteNullSecurityAttributes(NdrWriter ndr)
    {
        ndr.WriteReferent(true);     // lpSecurityAttributes present
        ndr.WriteUInt32(0);          // nLength
        ndr.WriteReferent(false);    // RpcSecurityDescriptor.lpSecurityDescriptor = NULL
        ndr.WriteUInt32(0);          // cbInSecurityDescriptor
        ndr.WriteUInt32(0);          // cbOutSecurityDescriptor
        ndr.WriteByte(0);            // bInheritHandle
        ndr.Align(4);                // pad (0x00; impacket 0xAAAAAA)
    }
}
