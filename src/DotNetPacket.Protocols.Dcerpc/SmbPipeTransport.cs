using DotNetPacket.Protocols.Smb;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// DCERPC over an SMB2 named pipe (ncacn_np): PDUs ride FSCTL_PIPE_TRANSCEIVE
/// (request+reply) or an SMB2 WRITE (no reply). This is how impacket's DCE/RPC
/// examples reach srvsvc/lsarpc/svcctl/samr over IPC$.
/// </summary>
public sealed class SmbPipeTransport : IDcerpcTransport
{
    // A named-pipe open: read + write + the usual attribute/control bits (matches
    // the access a Windows client requests for an RPC pipe).
    private const Smb2AccessMask PipeAccess = (Smb2AccessMask)0x0012019F;

    private readonly Smb2Client _client;
    private readonly uint _treeId;
    private readonly byte[] _fileId;

    private SmbPipeTransport(Smb2Client client, uint treeId, byte[] fileId)
    {
        _client = client;
        _treeId = treeId;
        _fileId = fileId;
    }

    /// <summary>Opens <paramref name="pipeName"/> (e.g. "srvsvc") on an already-connected IPC$ tree.</summary>
    public static SmbPipeTransport Open(Smb2Client client, uint ipcTreeId, string pipeName)
    {
        Smb2CreateResult create = client.Create(
            ipcTreeId,
            pipeName,
            PipeAccess,
            Smb2CreateDisposition.Open,
            Smb2CreateOptions.NonDirectoryFile,
            fileCreateContexts: false); // named-pipe open: no disk-oriented MxAc/QFid contexts

        if (!create.Succeeded)
        {
            throw new IOException($"Could not open pipe '{pipeName}': {NtStatus.Describe(create.Status)}");
        }

        return new SmbPipeTransport(client, ipcTreeId, create.Response.FileId);
    }

    public byte[] Transceive(byte[] pdu)
    {
        Smb2IoctlResult result = _client.Ioctl(_treeId, _fileId, Fsctl.PipeTransceive, pdu);
        if (!result.Succeeded)
        {
            throw new IOException($"Pipe transceive failed: {NtStatus.Describe(result.Status)}");
        }

        return result.Output;
    }

    /// <summary>
    /// Reads one further response PDU from the pipe (SMB2 READ), to reassemble a fragmented
    /// DCERPC response. On Windows, named pipes use message mode: each SMB2 READ returns a
    /// whole pipe message (one DCERPC fragment). Read the full message first, then parse the
    /// header to verify length. If the read returns only a partial fragment (BUFFER_OVERFLOW
    /// or short read), keep reading until we have the complete PDU.
    /// </summary>
    public byte[] Receive()
    {
        // First read: use a generous buffer size to capture the entire pipe message in one call.
        // For message-mode pipes (Windows), the whole DCERPC fragment arrives as one message.
        Smb2ReadResult result = _client.Read(_treeId, _fileId, 0, 65535);
        if (!result.Succeeded && result.Status != NtStatus.BufferOverflow)
        {
            throw new IOException($"Pipe read failed: {NtStatus.Describe(result.Status)}");
        }
        if (result.Data.Length < DcerpcHeader.Size)
        {
            throw new InvalidDataException($"Pipe read returned only {result.Data.Length} bytes (need at least {DcerpcHeader.Size} for DCERPC header).");
        }

        var reader = new DotNetPacket.Core.ByteReader(result.Data, DotNetPacket.Core.ByteOrder.Little);
        var parsed = new DcerpcHeader();
        parsed.Unpack(reader);
        if (parsed.FragLength < DcerpcHeader.Size)
        {
            throw new InvalidDataException($"DCERPC frag_length {parsed.FragLength} is smaller than the header.");
        }

        // If we got the whole fragment in one read, return it.
        if (result.Data.Length >= parsed.FragLength)
        {
            if (result.Data.Length == parsed.FragLength)
                return result.Data;
            // Trim to exact fragment length (shouldn't happen, but be safe).
            var exact = new byte[parsed.FragLength];
            Array.Copy(result.Data, exact, parsed.FragLength);
            return exact;
        }

        // Partial read (BUFFER_OVERFLOW): accumulate until we have the full fragment.
        var pdu = new byte[parsed.FragLength];
        Array.Copy(result.Data, pdu, result.Data.Length);
        int offset = result.Data.Length;
        while (offset < parsed.FragLength)
        {
            result = _client.Read(_treeId, _fileId, 0, parsed.FragLength - offset);
            if (!result.Succeeded && result.Status != NtStatus.BufferOverflow)
            {
                throw new IOException($"Pipe read failed: {NtStatus.Describe(result.Status)}");
            }
            if (result.Data.Length == 0)
            {
                throw new IOException("Pipe read returned no data mid-PDU.");
            }
            int toCopy = Math.Min(result.Data.Length, parsed.FragLength - offset);
            Array.Copy(result.Data, 0, pdu, offset, toCopy);
            offset += toCopy;
        }

        return pdu;
    }

    public void Send(byte[] pdu) => _client.Write(_treeId, _fileId, 0, pdu);

    public void Close() => _client.Close(_treeId, _fileId);
}
