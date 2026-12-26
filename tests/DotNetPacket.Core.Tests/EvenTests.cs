using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="Even"/> — the MS-EVEN (legacy EventLog Remoting
/// Protocol) read/recon request-body builders (OpenELW / OpenBELW / NumberOfRecords /
/// OldestRecord / ReadELW).
///
/// Each expected blob was produced offline (no network) by stock impacket 0.13.1 by
/// instantiating the matching request NDRCALL, setting exactly the fields the
/// corresponding <c>hElfr*</c> helper sets, and calling <c>.getData()</c>. Two
/// deterministic adjustments are applied to impacket's output and documented per
/// fixture:
///   (1) impacket's one non-null string Buffer pointer gets a heap-derived ReferentID;
///       it is forced to the sequential value this repo's <see cref="NdrWriter"/> emits
///       (0x00020000, then 0x00020004 for a second pointer).
///   (2) impacket pads NDR alignment with 0xBF "poison" bytes; the repo's
///       <see cref="NdrWriter"/> pads with 0x00, so any 0xBF alignment run is zeroed.
/// All other bytes are impacket's verbatim.
///
/// Lab/sample values only: log name "Security"/"System", backup path "C:\bkup.evt",
/// a fixed obviously-synthetic 20-byte IELF_HANDLE.
/// </summary>
public class EvenTests
{
    // A fixed, obviously-synthetic 20-byte IELF_HANDLE used across the handle fixtures.
    private static readonly byte[] Handle =
        Convert.FromHexString("000000000102030405060708090a0b0c0d0e0f10");

    [Fact]
    public void InterfaceUuidAndOpnums_MatchImpacket()
    {
        // Python oracle (impacket 0.13.1):
        //   even.MSRPC_UUID_EVEN.hex() -> 'dc3f27822ae3c3183f78827929dc23ea00000000'
        //   (uuidtup_to_bin(('82273FDC-E32A-18C3-3F78-827929DC23EA','0.0')))
        //   even.ElfrOpenELW.opnum=7, ElfrOpenBELW.opnum=9, ElfrNumberOfRecords.opnum=4,
        //   even.ElfrOldestRecord.opnum=5, ElfrReadELW.opnum=10
        Assert.Equal(new Guid("82273fdc-e32a-18c3-3f78-827929dc23ea"), Even.InterfaceUuid);
        Assert.Equal(0, Even.InterfaceVersionMajor);
        Assert.Equal(0, Even.InterfaceVersionMinor);
        Assert.Equal(7, Even.OpnumOpenELW);
        Assert.Equal(9, Even.OpnumOpenBELW);
        Assert.Equal(4, Even.OpnumNumberOfRecords);
        Assert.Equal(5, Even.OpnumOldestRecord);
        Assert.Equal(10, Even.OpnumReadELW);
        // 2.2.9 / 3.1.4.7 constants
        Assert.Equal(0x0007FFFFu, Even.MaxBatchBuff);
        Assert.Equal(0x6u, Even.DefaultReadFlags); // EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ
    }

    [Fact]
    public void BuildOpenELW_SecurityLog_MatchesImpacketBytes()
    {
        // Python oracle (impacket 0.13.1, offline):
        //   r = even.ElfrOpenELW()
        //   r['UNCServerName'] = NULL                       # hElfrOpenELW sets UNC = NULL
        //   r['ModuleName'] = 'Security'
        //   r['RegModuleName'] = NULL                       # helper default
        //   r['MajorVersion'] = 1; r['MinorVersion'] = 1
        //   # force ModuleName Buffer ReferentID (offset 8) to the repo's 0x00020000
        //   r.getData().hex()
        const string expected =
            "00000000" +                             // UNCServerName LPWSTR referent = NULL
            "1000" +                                 // ModuleName.Length = 0x10 (8 chars, no NUL)
            "1000" +                                 // ModuleName.MaximumLength = 0x10
            "00000200" +                             // ModuleName.Buffer referent (0x00020000, forced)
            "08000000" +                             // MaxCount = 8
            "00000000" +                             // Offset = 0
            "08000000" +                             // ActualCount = 8
            "53006500630075007200690074007900" +     // "Security" (16 bytes, no terminator)
            "0000" +                                 // RegModuleName.Length = 0
            "0000" +                                 // RegModuleName.MaximumLength = 0
            "00000000" +                             // RegModuleName.Buffer referent = NULL
            "01000000" +                             // MajorVersion = 1
            "01000000";                              // MinorVersion = 1

        byte[] stub = Even.BuildOpenELW("Security");

        Assert.Equal(expected, Convert.ToHexString(stub).ToLowerInvariant());
    }

    [Fact]
    public void BuildOpenELW_WithRegModuleName_MatchesImpacketBytes()
    {
        // Python oracle: as above but r['RegModuleName'] = 'System'; both Buffer referents
        //   (offsets 8 and 44) forced to the repo's sequential 0x00020000, 0x00020004.
        const string expected =
            "00000000" +                             // UNCServerName = NULL
            "10001000" +                             // ModuleName Length/MaximumLength = 0x10
            "00000200" +                             // ModuleName.Buffer referent (0x00020000)
            "080000000000000008000000" +             // Max=8, Off=0, Act=8
            "53006500630075007200690074007900" +     // "Security"
            "0c000c00" +                             // RegModuleName Length/MaximumLength = 0x0c (6 chars)
            "04000200" +                             // RegModuleName.Buffer referent (0x00020004)
            "060000000000000006000000" +             // Max=6, Off=0, Act=6
            "530079007300740065006d00" +             // "System" (12 bytes)
            "01000000" +                             // MajorVersion = 1
            "01000000";                              // MinorVersion = 1

        byte[] stub = Even.BuildOpenELW("Security", "System");

        Assert.Equal(expected, Convert.ToHexString(stub).ToLowerInvariant());
    }

    [Fact]
    public void BuildOpenBELW_BackupFile_MatchesImpacketBytes()
    {
        // Python oracle (impacket 0.13.1, offline):
        //   r = even.ElfrOpenBELW()
        //   r['UNCServerName'] = NULL
        //   r['BackupFileName'] = 'C:\\bkup.evt'
        //   r['MajorVersion'] = 1; r['MinorVersion'] = 1
        //   # Buffer ReferentID (offset 8) forced to 0x00020000; impacket's 0xbfbf
        //   # alignment pad after the 22-byte buffer zeroed to the repo's 0x0000.
        //   r.getData().hex()
        const string expected =
            "00000000" +                             // UNCServerName = NULL
            "16001600" +                             // Length / MaximumLength = 0x16
            "00000200" +                             // Buffer referent (0x00020000)
            "0b000000" +                             // MaxCount = 11
            "00000000" +                             // Offset = 0
            "0b000000" +                             // ActualCount = 11
            "43003a005c0062006b00750070002e00650076007400" + // "C:\bkup.evt" (22 bytes, no terminator)
            "0000" +                                 // 4-byte alignment pad (impacket 0xbfbf -> repo 0x0000)
            "01000000" +                             // MajorVersion = 1
            "01000000";                              // MinorVersion = 1

        byte[] stub = Even.BuildOpenBELW("C:\\bkup.evt");

        Assert.Equal(expected, Convert.ToHexString(stub).ToLowerInvariant());
    }

    [Fact]
    public void BuildNumberOfRecords_MatchesImpacketBytes()
    {
        // Python oracle: r = even.ElfrNumberOfRecords(); r['LogHandle'] = handle; r.getData().hex()
        const string expected = "000000000102030405060708090a0b0c0d0e0f10"; // just the 20-byte IELF_HANDLE

        byte[] stub = Even.BuildNumberOfRecords(Handle);

        Assert.Equal(expected, Convert.ToHexString(stub).ToLowerInvariant());
    }

    [Fact]
    public void BuildOldestRecordNumber_MatchesImpacketBytes()
    {
        // Python oracle: r = even.ElfrOldestRecord(); r['LogHandle'] = handle; r.getData().hex()
        const string expected = "000000000102030405060708090a0b0c0d0e0f10"; // just the 20-byte IELF_HANDLE

        byte[] stub = Even.BuildOldestRecordNumber(Handle);

        Assert.Equal(expected, Convert.ToHexString(stub).ToLowerInvariant());
    }

    [Fact]
    public void BuildReadELW_DefaultFlags_MatchesImpacketBytes()
    {
        // Python oracle (impacket 0.13.1, offline):
        //   r = even.ElfrReadELW()
        //   r['LogHandle'] = handle
        //   r['ReadFlags'] = even.EVENTLOG_SEEK_READ | even.EVENTLOG_FORWARDS_READ   # 0x6
        //   r['RecordOffset'] = 0
        //   r['NumberOfBytesToRead'] = even.MAX_BATCH_BUFF                            # 0x7ffff
        //   r.getData().hex()
        const string expected =
            "000000000102030405060708090a0b0c0d0e0f10" + // LogHandle (20-byte IELF_HANDLE)
            "06000000" +                                 // ReadFlags = 0x6 (SEEK | FORWARDS)
            "00000000" +                                 // RecordOffset = 0
            "ffff0700";                                  // NumberOfBytesToRead = 0x0007ffff

        byte[] stub = Even.BuildReadELW(Handle);

        Assert.Equal(expected, Convert.ToHexString(stub).ToLowerInvariant());
    }
}
