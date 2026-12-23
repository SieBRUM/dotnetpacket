using DotNetPacket.Protocols.Smb;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Byte-exact checks for the SMB2 write-path info structures used by the smbclient port
/// (put/mkdir/rmdir/rm/mv). The FILE_RENAME_INFORMATION reference is produced by stock impacket
/// (<c>smb3structs.FILE_RENAME_INFORMATION_TYPE_2</c>); the higher-level CREATE/WRITE/SET_INFO
/// orchestration is validated live against the lab Samba server.
/// </summary>
public class SmbWriteInfoTests
{
    [Fact]
    public void FileRenameInformation_MatchesImpacketBytes()
    {
        // impacket FILE_RENAME_INFORMATION_TYPE_2 for "newdir\moved.txt", ReplaceIfExists=1.
        byte[] expected = Convert.FromHexString(
            "01000000000000000000000000000000200000006e00650077006400690072005c006d006f007600650064002e00740078007400");

        byte[] actual = FileRenameInformation.Build(@"newdir\moved.txt", replaceIfExists: true);

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void FileRenameInformation_ReplaceFlagClears()
    {
        byte[] b = FileRenameInformation.Build("x", replaceIfExists: false);
        Assert.Equal(0, b[0]);         // ReplaceIfExists = 0
        Assert.Equal(2u, (uint)(b[16] | (b[17] << 8) | (b[18] << 16) | (b[19] << 24))); // FileNameLength = 2 ("x" UTF-16LE)
    }

    [Fact]
    public void FileGenericWrite_IsExpandedAccessMask()
    {
        // FILE_GENERIC_WRITE = WRITE_DATA|APPEND_DATA|WRITE_EA|WRITE_ATTRIBUTES|READ_CONTROL|SYNCHRONIZE.
        const uint expected = 0x00000002 | 0x00000004 | 0x00000010 | 0x00000100 | 0x00020000 | 0x00100000;
        Assert.Equal(expected, (uint)Smb2AccessMask.FileGenericWrite);
    }
}
