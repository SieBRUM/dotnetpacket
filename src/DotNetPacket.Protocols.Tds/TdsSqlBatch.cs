using System.Text;
using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Tds;

/// <summary>
/// Builds the body of a TDS SQL_BATCH message (MS-TDS 2.2.6.7) — the packet <c>mssqlclient.py</c>
/// sends to run a T-SQL statement after login. Port of impacket's <c>MSSQL._build_batch_data</c>.
///
/// <para>A real modern client (SqlClient / ODBC on TDS 7.2+) prepends an ALL_HEADERS stream header
/// carrying a TRANSACTION_DESCRIPTOR; this builder always emits it (byte-identical to impacket's
/// TDS-8.0 path). Stock impacket's default 7.x path <em>omits</em> ALL_HEADERS, so emitting it is both
/// more realistic and divergent from the impacket default — see docs/WIRE_DIFF.md.</para>
/// </summary>
public static class TdsSqlBatch
{
    // ALL_HEADERS (MS-TDS 2.2.5.3): TotalLength(4) + one header {Length(4) + Type(2) + Data}.
    private const uint AllHeadersTotalLength = 22;          // 4 + 18
    private const uint TransactionDescriptorHeaderLength = 18; // 4 + 2 + 8 + 4
    private const ushort HeaderTypeTransactionDescriptor = 2;

    /// <summary>Builds the SQL_BATCH body: ALL_HEADERS (transaction descriptor) + the SQL text (UTF-16LE, CRLF-terminated).</summary>
    public static byte[] Build(string sql)
    {
        var w = new ByteWriter(ByteOrder.Little);
        w.WriteUInt32(AllHeadersTotalLength);              // ALL_HEADERS.TotalLength (includes itself)
        w.WriteUInt32(TransactionDescriptorHeaderLength);  // Header.HeaderLength
        w.WriteUInt16(HeaderTypeTransactionDescriptor);    // Header.HeaderType
        w.WriteUInt64(0);                                  // TransactionDescriptor (no active transaction)
        w.WriteUInt32(1);                                  // OutstandingRequestCount
        w.WriteBytes(Encoding.Unicode.GetBytes(sql + "\r\n"));
        return w.ToArray();
    }
}
