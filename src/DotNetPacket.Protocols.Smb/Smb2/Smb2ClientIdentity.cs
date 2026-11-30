using System.Security.Cryptography;
using System.Text;

namespace DotNetPacket.Protocols.Smb;

/// <summary>
/// The stable SMB2 <c>ClientGuid</c> a realistic client presents (MS-SMB2 2.2.3). A real Windows
/// machine uses a <em>stable per-machine</em> GUID (its registry MachineGuid) that persists across
/// connections and reboots; impacket — and DotNetPacket before this — generate a fresh random GUID per
/// connection, so "the ClientGuid changes on every connection from one host" is a tool tell. This
/// derives one stable GUID per machine (from <c>/etc/machine-id</c>, falling back to the hostname) and
/// caches it, so repeated runs from the same lab host reuse the same value, like a real client. See
/// <c>docs/REALISM.md</c>.
/// </summary>
public static class Smb2ClientIdentity
{
    private static byte[]? _override;
    private static readonly byte[] Stable = Derive();

    /// <summary>The 16-byte ClientGuid to advertise (a copy, so callers can't mutate the cached value).</summary>
    public static byte[] ClientGuid => (byte[])(_override ?? Stable).Clone();

    /// <summary>
    /// Pins a specific ClientGuid for this process (the CLI's <c>-client-guid</c>) — e.g. to reproduce
    /// a particular host identity in a study. Must be 16 bytes. Passing null restores the derived GUID.
    /// </summary>
    public static void Override(byte[]? guid)
    {
        if (guid is not null && guid.Length != 16)
        {
            throw new ArgumentException("ClientGuid must be 16 bytes.", nameof(guid));
        }

        _override = guid is null ? null : (byte[])guid.Clone();
    }

    /// <summary>Parses a ClientGuid from a GUID string (<c>{...}</c>/dashed) or 32 hex chars.</summary>
    public static byte[] Parse(string value)
    {
        string v = value.Trim();
        if (Guid.TryParse(v, out Guid g))
        {
            return g.ToByteArray(); // little-endian layout, exactly how it goes on the wire
        }

        string hex = v.Replace("-", string.Empty).Replace("{", string.Empty).Replace("}", string.Empty);
        if (hex.Length == 32)
        {
            return Convert.FromHexString(hex);
        }

        throw new FormatException($"'{value}' is not a GUID or 32 hex chars.");
    }

    // A stable 16-byte GUID derived from a per-machine seed. Hash the seed and set the version (4) and
    // variant nibbles so it is a well-formed random-looking GUID, like a real machine's MachineGuid.
    private static byte[] Derive()
    {
        string? seed = TryReadMachineId();
        if (string.IsNullOrEmpty(seed))
        {
            seed = Environment.MachineName;
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes("DotNetPacket-ClientGuid\0" + seed));
        var guid = new byte[16];
        Array.Copy(hash, guid, 16);
        guid[7] = (byte)((guid[7] & 0x0F) | 0x40); // version 4
        guid[8] = (byte)((guid[8] & 0x3F) | 0x80); // RFC 4122 variant
        return guid;
    }

    private static string? TryReadMachineId()
    {
        try
        {
            foreach (string path in new[] { "/etc/machine-id", "/var/lib/dbus/machine-id" })
            {
                if (File.Exists(path))
                {
                    string id = File.ReadAllText(path).Trim();
                    if (id.Length > 0)
                    {
                        return id;
                    }
                }
            }
        }
        catch
        {
            // Unreadable (permissions, sandbox) — fall back to the hostname.
        }

        return null;
    }
}
