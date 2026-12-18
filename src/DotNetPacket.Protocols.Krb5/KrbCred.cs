using System.Formats.Asn1;
using System.Numerics;
using System.Text;

namespace DotNetPacket.Protocols.Krb5;

/// <summary>
/// Reads and writes the Kerberos <c>KRB-CRED</c> message (RFC 4120 §5.8.1), the DER structure a
/// <c>.kirbi</c> file holds (mimikatz / kekeo / Rubeus). A kirbi is the serialized credential:
/// one or more <c>Ticket</c>s plus an <c>EncKrbCredPart</c> whose <c>KrbCredInfo</c> carries the
/// session key, principals, flags and times — exactly the fields a ccache credential stores. This
/// converts between the two so DotNetPacket's tickets interoperate with the kirbi toolchain, the
/// mapping used by impacket's <c>ticketConverter.py</c> (<c>CCache.loadKirbiFile</c> /
/// <c>saveKirbiFile</c>).
///
/// A kirbi's <c>enc-part</c> is stored in the clear (encryption-type 0) by every tool that writes
/// one, so this reads/writes that cleartext form only; an encrypted KRB-CRED needs the session key
/// to open and is not what a .kirbi file contains.
/// </summary>
public static class KrbCred
{
    private const int Pvno = 5;
    private const int MsgTypeKrbCred = 22;   // [APPLICATION 22]
    private const int EncKrbCredPartTag = 29; // [APPLICATION 29]
    private const int NtPrincipal = 1;
    private const int NtSrvInst = 2;

    private static Asn1Tag Ctx(int n) => new(TagClass.ContextSpecific, n, isConstructed: true);

    /// <summary>The first byte of a kirbi (KRB-CRED [APPLICATION 22]) DER encoding: 0x76.</summary>
    public const byte KirbiFileId = 0x76;

    /// <summary>The first byte of an MIT ccache v4 file: 0x05.</summary>
    public const byte CcacheFileId = 0x05;

    /// <summary>True if the bytes look like a kirbi (KRB-CRED) rather than a ccache.</summary>
    public static bool IsKirbi(byte[] data) => data.Length > 0 && data[0] == KirbiFileId;

    /// <summary>True if the bytes look like an MIT ccache v4 file.</summary>
    public static bool IsCcache(byte[] data) => data.Length > 0 && data[0] == CcacheFileId;

    /// <summary>
    /// Parses a kirbi (KRB-CRED DER) into ccache credentials. Each <c>KrbCredInfo</c> is paired with
    /// the <c>Ticket</c> at the same index in the <c>tickets</c> field.
    /// </summary>
    public static IReadOnlyList<CcacheCredential> Parse(byte[] kirbi)
    {
        var top = new AsnReader(kirbi, AsnEncodingRules.DER);
        AsnReader body = top.ReadSequence(new Asn1Tag(TagClass.Application, MsgTypeKrbCred)).ReadSequence();

        var tickets = new List<byte[]>();
        byte[] encPartCipher = Array.Empty<byte>();
        int encPartEtype = 0;

        while (body.HasData)
        {
            Asn1Tag t = body.PeekTag();
            switch (t.TagValue)
            {
                case 0: // pvno [0]
                case 1: // msg-type [1]
                    body.ReadEncodedValue();
                    break;
                case 2: // tickets [2] SEQUENCE OF Ticket
                {
                    AsnReader seq = body.ReadSequence(Ctx(2)).ReadSequence();
                    while (seq.HasData)
                    {
                        tickets.Add(seq.ReadEncodedValue().ToArray());
                    }

                    break;
                }

                case 3: // enc-part [3] EncryptedData
                {
                    AsnReader enc = body.ReadSequence(Ctx(3)).ReadSequence();
                    while (enc.HasData)
                    {
                        Asn1Tag et = enc.PeekTag();
                        if (et.TagValue == 0)
                        {
                            encPartEtype = (int)enc.ReadSequence(Ctx(0)).ReadInteger();
                        }
                        else if (et.TagValue == 2)
                        {
                            encPartCipher = enc.ReadSequence(Ctx(2)).ReadOctetString();
                        }
                        else
                        {
                            enc.ReadEncodedValue(); // kvno [1]
                        }
                    }

                    break;
                }

                default:
                    body.ReadEncodedValue();
                    break;
            }
        }

        if (encPartEtype != 0)
        {
            throw new NotSupportedException(
                $"KRB-CRED enc-part is encrypted (etype {encPartEtype}); a .kirbi stores it in cleartext (etype 0).");
        }

        List<KrbCredInfo> infos = ParseEncKrbCredPart(encPartCipher);

        var creds = new List<CcacheCredential>(infos.Count);
        for (int i = 0; i < infos.Count; i++)
        {
            KrbCredInfo info = infos[i];
            byte[] ticket = i < tickets.Count ? tickets[i] : Array.Empty<byte>();
            creds.Add(new CcacheCredential(
                info.ClientName, info.ClientRealm, info.ServerName, info.ServerRealm,
                info.KeyType, info.Key,
                info.AuthTime, info.StartTime, info.EndTime, info.RenewTill,
                info.Flags, ticket));
        }

        return creds;
    }

    /// <summary>Serializes ccache credentials into a kirbi (KRB-CRED DER, cleartext enc-part).</summary>
    public static byte[] Build(IReadOnlyList<CcacheCredential> creds)
    {
        if (creds.Count == 0)
        {
            throw new InvalidOperationException("no credentials to write to a kirbi.");
        }

        byte[] encKrbCredPart = BuildEncKrbCredPart(creds);

        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence(new Asn1Tag(TagClass.Application, MsgTypeKrbCred)))
        using (w.PushSequence())
        {
            using (w.PushSequence(Ctx(0)))
            {
                w.WriteInteger(Pvno);
            }

            using (w.PushSequence(Ctx(1)))
            {
                w.WriteInteger(MsgTypeKrbCred);
            }

            // tickets [2] SEQUENCE OF Ticket (each credential's ticket, in order).
            using (w.PushSequence(Ctx(2)))
            using (w.PushSequence())
            {
                foreach (CcacheCredential c in creds)
                {
                    w.WriteEncodedValue(c.Ticket);
                }
            }

            // enc-part [3] EncryptedData { etype [0] 0, cipher [2] EncKrbCredPart }.
            using (w.PushSequence(Ctx(3)))
            using (w.PushSequence())
            {
                using (w.PushSequence(Ctx(0)))
                {
                    w.WriteInteger(0);
                }

                using (w.PushSequence(Ctx(2)))
                {
                    w.WriteOctetString(encKrbCredPart);
                }
            }
        }

        return w.Encode();
    }

    // EncKrbCredPart ::= [APPLICATION 29] SEQUENCE { ticket-info [0] SEQUENCE OF KrbCredInfo, ... }
    private static byte[] BuildEncKrbCredPart(IReadOnlyList<CcacheCredential> creds)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence(new Asn1Tag(TagClass.Application, EncKrbCredPartTag)))
        using (w.PushSequence())
        using (w.PushSequence(Ctx(0)))
        using (w.PushSequence())
        {
            foreach (CcacheCredential c in creds)
            {
                WriteKrbCredInfo(w, c);
            }
        }

        return w.Encode();
    }

    // KrbCredInfo ::= SEQUENCE { key[0], prealm[1], pname[2], flags[3], authtime[4], starttime[5],
    //                            endtime[6], renew-till[7], srealm[8], sname[9] }
    private static void WriteKrbCredInfo(AsnWriter w, CcacheCredential c)
    {
        using (w.PushSequence())
        {
            // key [0] EncryptionKey { keytype [0] Int32, keyvalue [1] OCTET STRING }
            using (w.PushSequence(Ctx(0)))
            using (w.PushSequence())
            {
                using (w.PushSequence(Ctx(0)))
                {
                    w.WriteInteger(c.KeyType);
                }

                using (w.PushSequence(Ctx(1)))
                {
                    w.WriteOctetString(c.Key);
                }
            }

            using (w.PushSequence(Ctx(1)))
            {
                w.WriteEncodedValue(Der.GeneralString(c.ClientRealm));
            }

            using (w.PushSequence(Ctx(2)))
            {
                WritePrincipalName(w, NtPrincipal, c.ClientName);
            }

            using (w.PushSequence(Ctx(3)))
            {
                w.WriteBitString(NormalizeFlags(c.Flags), unusedBitCount: 0);
            }

            using (w.PushSequence(Ctx(4)))
            {
                w.WriteGeneralizedTime(c.AuthTime.ToUniversalTime(), omitFractionalSeconds: true);
            }

            using (w.PushSequence(Ctx(5)))
            {
                w.WriteGeneralizedTime(c.StartTime.ToUniversalTime(), omitFractionalSeconds: true);
            }

            using (w.PushSequence(Ctx(6)))
            {
                w.WriteGeneralizedTime(c.EndTime.ToUniversalTime(), omitFractionalSeconds: true);
            }

            using (w.PushSequence(Ctx(7)))
            {
                w.WriteGeneralizedTime(c.RenewTill.ToUniversalTime(), omitFractionalSeconds: true);
            }

            using (w.PushSequence(Ctx(8)))
            {
                w.WriteEncodedValue(Der.GeneralString(c.ServerRealm));
            }

            using (w.PushSequence(Ctx(9)))
            {
                WritePrincipalName(w, NtSrvInst, c.ServerName);
            }
        }
    }

    private static void WritePrincipalName(AsnWriter w, int nameType, string nameWithComponents)
    {
        using (w.PushSequence())
        {
            using (w.PushSequence(Ctx(0)))
            {
                w.WriteInteger(nameType);
            }

            using (w.PushSequence(Ctx(1)))
            using (w.PushSequence())
            {
                foreach (string component in nameWithComponents.Split('/'))
                {
                    w.WriteEncodedValue(Der.GeneralString(component));
                }
            }
        }
    }

    private static List<KrbCredInfo> ParseEncKrbCredPart(byte[] cipher)
    {
        var top = new AsnReader(cipher, AsnEncodingRules.DER);
        AsnReader body = top.ReadSequence(new Asn1Tag(TagClass.Application, EncKrbCredPartTag)).ReadSequence();

        var infos = new List<KrbCredInfo>();
        while (body.HasData)
        {
            Asn1Tag t = body.PeekTag();
            if (t.TagValue == 0) // ticket-info [0] SEQUENCE OF KrbCredInfo
            {
                AsnReader seq = body.ReadSequence(Ctx(0)).ReadSequence();
                while (seq.HasData)
                {
                    infos.Add(ParseKrbCredInfo(seq.ReadSequence()));
                }
            }
            else
            {
                body.ReadEncodedValue(); // nonce / timestamp / addresses
            }
        }

        return infos;
    }

    private static KrbCredInfo ParseKrbCredInfo(AsnReader r)
    {
        var info = new KrbCredInfo();
        while (r.HasData)
        {
            Asn1Tag t = r.PeekTag();
            switch (t.TagValue)
            {
                case 0: // key [0] EncryptionKey
                {
                    AsnReader key = r.ReadSequence(Ctx(0)).ReadSequence();
                    while (key.HasData)
                    {
                        Asn1Tag kt = key.PeekTag();
                        if (kt.TagValue == 0)
                        {
                            info.KeyType = (int)key.ReadSequence(Ctx(0)).ReadInteger();
                        }
                        else if (kt.TagValue == 1)
                        {
                            info.Key = key.ReadSequence(Ctx(1)).ReadOctetString();
                        }
                        else
                        {
                            key.ReadEncodedValue();
                        }
                    }

                    break;
                }

                case 1: // prealm [1] Realm
                    info.ClientRealm = ReadGeneralString(r.ReadSequence(Ctx(1)));
                    break;
                case 2: // pname [2] PrincipalName
                    info.ClientName = ReadPrincipalName(r.ReadSequence(Ctx(2)));
                    break;
                case 3: // flags [3] TicketFlags (BIT STRING)
                    info.Flags = NormalizeFlags(r.ReadSequence(Ctx(3)).ReadBitString(out _));
                    break;
                case 4: // authtime [4]
                    info.AuthTime = r.ReadSequence(Ctx(4)).ReadGeneralizedTime();
                    break;
                case 5: // starttime [5]
                    info.StartTime = r.ReadSequence(Ctx(5)).ReadGeneralizedTime();
                    break;
                case 6: // endtime [6]
                    info.EndTime = r.ReadSequence(Ctx(6)).ReadGeneralizedTime();
                    break;
                case 7: // renew-till [7]
                    info.RenewTill = r.ReadSequence(Ctx(7)).ReadGeneralizedTime();
                    break;
                case 8: // srealm [8] Realm
                    info.ServerRealm = ReadGeneralString(r.ReadSequence(Ctx(8)));
                    break;
                case 9: // sname [9] PrincipalName
                    info.ServerName = ReadPrincipalName(r.ReadSequence(Ctx(9)));
                    break;
                default:
                    r.ReadEncodedValue();
                    break;
            }
        }

        return info;
    }

    private static string ReadPrincipalName(AsnReader pn)
    {
        AsnReader seq = pn.ReadSequence();
        seq.ReadSequence(Ctx(0)).ReadInteger(); // name-type (ignored; our ccache model fixes it)
        AsnReader strings = seq.ReadSequence(Ctx(1)).ReadSequence();
        var components = new List<string>();
        while (strings.HasData)
        {
            components.Add(ReadGeneralString(strings));
        }

        return string.Join('/', components);
    }

    /// <summary>Reads one DER GeneralString (tag 0x1B) that AsnReader does not decode natively.</summary>
    private static string ReadGeneralString(AsnReader r)
    {
        byte[] tlv = r.ReadEncodedValue().ToArray();
        int p = 1; // skip the 0x1B tag
        int len = tlv[p++];
        if (len >= 0x80)
        {
            int count = len & 0x7F;
            len = 0;
            for (int i = 0; i < count; i++)
            {
                len = (len << 8) | tlv[p++];
            }
        }

        return Encoding.ASCII.GetString(tlv, p, len);
    }

    // Ticket flags are a 32-bit value; keep exactly four bytes so the ccache tktflags round-trip.
    private static byte[] NormalizeFlags(byte[] flags)
    {
        if (flags.Length == 4)
        {
            return flags;
        }

        var four = new byte[4];
        Array.Copy(flags, 0, four, 0, Math.Min(4, flags.Length));
        return four;
    }

    private sealed class KrbCredInfo
    {
        public string ClientName { get; set; } = string.Empty;
        public string ClientRealm { get; set; } = string.Empty;
        public string ServerName { get; set; } = string.Empty;
        public string ServerRealm { get; set; } = string.Empty;
        public int KeyType { get; set; }
        public byte[] Key { get; set; } = Array.Empty<byte>();
        public DateTimeOffset AuthTime { get; set; }
        public DateTimeOffset StartTime { get; set; }
        public DateTimeOffset EndTime { get; set; }
        public DateTimeOffset RenewTill { get; set; }
        public byte[] Flags { get; set; } = new byte[4];
    }
}
