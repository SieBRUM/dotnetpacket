using DotNetPacket.Protocols.Tds;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Byte-exact check for the TDS SQL_BATCH body builder (<see cref="TdsSqlBatch"/>). The reference is
/// produced by stock impacket (<c>MSSQL._build_batch_data</c> with the TDS-8.0 ALL_HEADERS path), so a
/// match proves the ALL_HEADERS transaction descriptor and the UTF-16LE/CRLF SQL text are correct.
/// </summary>
public class TdsSqlBatchTests
{
    [Fact]
    public void Build_MatchesImpacketAllHeadersBatch()
    {
        // impacket _build_batch_data("SELECT @@version") with tds8 = True.
        byte[] expected = Convert.FromHexString(
            "16000000120000000200000000000000000001000000530045004c00450043005400200040004000760065007200730069006f006e000d000a00");

        Assert.Equal(expected, TdsSqlBatch.Build("SELECT @@version"));
    }

    [Fact]
    public void Build_PrependsAllHeaders()
    {
        byte[] b = TdsSqlBatch.Build("x");
        // ALL_HEADERS: TotalLength=22, HeaderLength=18, Type=2 (transaction descriptor).
        Assert.Equal(22u, (uint)(b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)));
        Assert.Equal(18u, (uint)(b[4] | (b[5] << 8) | (b[6] << 16) | (b[7] << 24)));
        Assert.Equal(2, b[8] | (b[9] << 8));
        // Body follows the 22-byte header: "x\r\n" in UTF-16LE = 6 bytes.
        Assert.Equal(22 + 6, b.Length);
    }
}
