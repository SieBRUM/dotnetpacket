using System.Text;
using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// DUALSTRINGARRAY (MS-DCOM 2.2.19.1): the paired lists of network bindings (STRINGBINDINGs) and
/// security bindings (SECURITYBINDINGs) an object exporter hands back, e.g. in ResolveOxid2 /
/// ServerAlive2. The string section runs from the start to <c>wSecurityOffset</c> (in 16-bit units),
/// each section a sequence of entries terminated by a zero word. Port of impacket
/// <c>dcomrt.DUALSTRINGARRAY</c>.
///
/// This models the inner structure (wNumEntries, wSecurityOffset, aStringArray); the NDR conformant
/// MaxCount that precedes it inside a pointer is handled by the call-level parser.
/// </summary>
public sealed class DualStringArray
{
    public IReadOnlyList<StringBinding> StringBindings { get; set; } = new List<StringBinding>();

    public IReadOnlyList<SecurityBinding> SecurityBindings { get; set; } = new List<SecurityBinding>();

    /// <summary>Picks the first ncacn_ip_tcp (tower id 7) address whose host matches <paramref name="target"/>,
    /// else the first tower-7 address, else null. The <c>[port]</c> suffix is preserved.</summary>
    public string? SelectTcpBinding(string? target = null)
    {
        var tcp = StringBindings.Where(b => b.TowerId == DcomConstants.TowerIdDodTcp).ToList();
        if (tcp.Count == 0)
        {
            return null;
        }

        if (target is not null)
        {
            foreach (StringBinding b in tcp)
            {
                string host = b.NetworkAddr.Split('[')[0];
                if (host.Contains(target, StringComparison.OrdinalIgnoreCase) ||
                    target.Contains(host, StringComparison.OrdinalIgnoreCase))
                {
                    return b.NetworkAddr;
                }
            }
        }

        return tcp[0].NetworkAddr;
    }

    public byte[] Pack()
    {
        byte[] str = PackBindings(StringBindings.Select(b => ((ushort[])new[] { b.TowerId }, b.NetworkAddr)));
        byte[] sec = PackBindings(SecurityBindings.Select(b => ((ushort[])new[] { b.AuthnSvc, b.Reserved }, b.PrincipalName)));

        var w = new ByteWriter(ByteOrder.Little);
        ushort numEntries = (ushort)((str.Length + sec.Length) / 2);
        ushort securityOffset = (ushort)(str.Length / 2);
        w.WriteUInt16(numEntries);
        w.WriteUInt16(securityOffset);
        w.WriteBytes(str);
        w.WriteBytes(sec);
        return w.ToArray();
    }

    public static DualStringArray Parse(ByteReader r)
    {
        ushort numEntries = r.ReadUInt16();
        ushort securityOffset = r.ReadUInt16();
        byte[] raw = r.ReadBytes(numEntries * 2);

        int split = securityOffset * 2;
        var dsa = new DualStringArray
        {
            StringBindings = ParseStringBindings(raw.AsSpan(0, Math.Min(split, raw.Length))),
            SecurityBindings = ParseSecurityBindings(raw.AsSpan(Math.Min(split, raw.Length))),
        };
        return dsa;
    }

    private static byte[] PackBindings(IEnumerable<(ushort[] Leading, string Text)> entries)
    {
        var w = new ByteWriter(ByteOrder.Little);
        bool any = false;
        foreach ((ushort[] leading, string text) in entries)
        {
            any = true;
            foreach (ushort u in leading)
            {
                w.WriteUInt16(u);
            }

            w.WriteBytes(Encoding.Unicode.GetBytes(text));
            w.WriteUInt16(0); // WIDESTR NUL terminator
        }

        w.WriteUInt16(0); // section terminator (a zero leading word)
        _ = any;
        return w.ToArray();
    }

    private static List<StringBinding> ParseStringBindings(ReadOnlySpan<byte> bytes)
    {
        var list = new List<StringBinding>();
        int p = 0;
        while (p + 2 <= bytes.Length)
        {
            ushort towerId = (ushort)(bytes[p] | (bytes[p + 1] << 8));
            p += 2;
            if (towerId == 0)
            {
                break;
            }

            string addr = ReadWideZ(bytes, ref p);
            list.Add(new StringBinding(towerId, addr));
        }

        return list;
    }

    private static List<SecurityBinding> ParseSecurityBindings(ReadOnlySpan<byte> bytes)
    {
        var list = new List<SecurityBinding>();
        int p = 0;
        while (p + 4 <= bytes.Length)
        {
            ushort authnSvc = (ushort)(bytes[p] | (bytes[p + 1] << 8));
            if (authnSvc == 0)
            {
                break;
            }

            ushort reserved = (ushort)(bytes[p + 2] | (bytes[p + 3] << 8));
            p += 4;
            string princ = ReadWideZ(bytes, ref p);
            list.Add(new SecurityBinding(authnSvc, reserved, princ));
        }

        return list;
    }

    private static string ReadWideZ(ReadOnlySpan<byte> bytes, ref int p)
    {
        int start = p;
        while (p + 2 <= bytes.Length && !(bytes[p] == 0 && bytes[p + 1] == 0))
        {
            p += 2;
        }

        string value = Encoding.Unicode.GetString(bytes.Slice(start, p - start));
        p += 2; // skip the NUL terminator
        return value;
    }
}
