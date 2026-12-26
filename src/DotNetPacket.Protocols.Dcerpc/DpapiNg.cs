using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Offline DPAPI-NG decryption (impacket <c>dpapi_ng</c>): parses the DPAPI-NG blob structures
/// (<c>KeyIdentifier</c>, <c>GroupKeyEnvelope</c>, <c>EncryptedPasswordBlob</c> and its CMS
/// <c>ContentInfo</c>/<c>EnvelopedData</c> wrapper), derives the key-encryption key (KEK) from a
/// KDS root key via the SP800-108-CTR-HMAC-SHA512 KDF chain (<c>compute_l2_key</c> +
/// <c>compute_kek</c>), AES-unwraps the content-encryption key (RFC 3394) and AES-256-GCM-decrypts
/// the protected secret. This is the scheme behind Windows LAPS v2 (<c>msLAPS-EncryptedPassword</c>)
/// and gMSA managed passwords.
/// </summary>
/// <remarks>
/// Decrypt/parse-only and fully offline, mirroring impacket <c>dpapi_ng.py</c> byte-for-byte on the
/// crypto path: <see cref="Sp800108CounterHmacSha512"/> = impacket <c>SP800_108_Counter</c>,
/// <see cref="ComputeL2Key"/> = <c>compute_l2_key</c>, <see cref="ComputeKek"/> = <c>compute_kek</c>
/// (the non-public-key / <c>-root-key</c> offline path), <see cref="AesUnwrap"/> = <c>aes_unwrap</c>,
/// <see cref="DecryptPlaintextGcm"/> = <c>decrypt_plaintext</c>. The ECDH / FFC-DH key-agreement path
/// (<c>generate_kek_secret_from_pubkey</c>, deriving the root key from a DC public key) is out of
/// scope: a public-key <see cref="KeyIdentifier"/> (Flags bit 0 set) throws
/// <see cref="NotSupportedException"/>. The KDS root key is taken as an input, exactly as impacket's
/// offline <c>-root-key</c> mode does.
/// </remarks>
public static class DpapiNg
{
    /// <summary>impacket <c>KDS_SERVICE_LABEL = "KDS service\0".encode("utf-16-le")</c>.</summary>
    public static readonly byte[] KdsServiceLabel = Encoding.Unicode.GetBytes("KDS service\0");

    /// <summary>impacket <c>KEK_PUBLIC_KEY_LABEL = "KDS public key\0".encode("utf-16le")</c>.</summary>
    public static readonly byte[] KekPublicKeyLabel = Encoding.Unicode.GetBytes("KDS public key\0");

    // ---------------------------------------------------------------------
    // Structures
    // ---------------------------------------------------------------------

    /// <summary>impacket <c>dpapi_ng.KeyIdentifier</c>: identifies a KDS root key + L0/L1/L2 leaf.</summary>
    public sealed class KeyIdentifier
    {
        public uint Version { get; set; }
        public uint Magic { get; set; }
        public uint Flags { get; set; }
        public int L0Index { get; set; }
        public int L1Index { get; set; }
        public int L2Index { get; set; }
        public byte[] RootKeyId { get; set; } = new byte[16];
        public byte[] Unknown { get; set; } = Array.Empty<byte>();
        public byte[] Domain { get; set; } = Array.Empty<byte>();
        public byte[] Forest { get; set; } = Array.Empty<byte>();

        /// <summary>impacket <c>is_public_key</c>: Flags bit 0 — the (unsupported) DH/ECDH path.</summary>
        public bool IsPublicKey => (Flags & 1) != 0;

        public static KeyIdentifier Parse(byte[] raw, int offset = 0)
        {
            var c = new Cursor(raw, offset);
            var k = new KeyIdentifier
            {
                Version = c.U32(),
                Magic = c.U32(),
                Flags = c.U32(),
                L0Index = (int)c.U32(),
                L1Index = (int)c.U32(),
                L2Index = (int)c.U32(),
                RootKeyId = c.Take(16),
            };
            int unknownLen = (int)c.U32();
            int domainLen = (int)c.U32();
            int forestLen = (int)c.U32();
            k.Unknown = c.Take(unknownLen);
            k.Domain = c.Take(domainLen);
            k.Forest = c.Take(forestLen);
            return k;
        }
    }

    /// <summary>impacket <c>gkdi.GroupKeyEnvelope</c>: the GKDI GetKey result carrying the L1/L2 seed keys.</summary>
    public sealed class GroupKeyEnvelope
    {
        public uint Version { get; set; }
        public uint Magic { get; set; }
        public uint Flags { get; set; }
        public int L0Index { get; set; }
        public int L1Index { get; set; }
        public int L2Index { get; set; }
        public byte[] RootKeyId { get; set; } = new byte[16];

        /// <summary>Decoded <c>KdfPara.HashName</c> (e.g. "SHA512\0"); drives the KDF HMAC choice.</summary>
        public string HashName { get; set; } = "SHA512\0";

        public byte[] SecAlgo { get; set; } = Array.Empty<byte>();
        public int PrivKeyLength { get; set; }
        public byte[] Domain { get; set; } = Array.Empty<byte>();
        public byte[] Forest { get; set; } = Array.Empty<byte>();
        public byte[] L1Key { get; set; } = Array.Empty<byte>();
        public byte[] L2Key { get; set; } = Array.Empty<byte>();

        public static GroupKeyEnvelope Parse(byte[] raw, int offset = 0)
        {
            var c = new Cursor(raw, offset);
            var g = new GroupKeyEnvelope
            {
                Version = c.U32(),
                Magic = c.U32(),
                Flags = c.U32(),
                L0Index = (int)c.U32(),
                L1Index = (int)c.U32(),
                L2Index = (int)c.U32(),
                RootKeyId = c.Take(16),
            };
            int kdfAlgoLen = (int)c.U32();
            int kdfParaLen = (int)c.U32();
            int secAlgoLen = (int)c.U32();
            int secParaLen = (int)c.U32();
            g.PrivKeyLength = (int)c.U32();
            c.U32(); // PubKeyLength
            int l1KeyLen = (int)c.U32();
            int l2KeyLen = (int)c.U32();
            int domainLen = (int)c.U32();
            int forestLen = (int)c.U32();

            c.Take(kdfAlgoLen); // KdfAlgo (e.g. "SP800_108_CTR_HMAC")
            byte[] kdfPara = c.Take(kdfParaLen);
            g.SecAlgo = c.Take(secAlgoLen);
            c.Take(secParaLen); // SecPara
            g.Domain = c.Take(domainLen);
            g.Forest = c.Take(forestLen);
            g.L1Key = c.Take(l1KeyLen);
            g.L2Key = c.Take(l2KeyLen);

            // KDFParameter: Unknown1,Unknown2,HashLen,Unknown3, HashName[HashLen]
            if (kdfPara.Length >= 16)
            {
                int hashLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(kdfPara.AsSpan(8, 4));
                const int hashStart = 16;
                if (hashStart + hashLen <= kdfPara.Length)
                {
                    g.HashName = Encoding.Unicode.GetString(kdfPara, hashStart, hashLen);
                }
            }
            return g;
        }
    }

    /// <summary>impacket <c>dpapi_ng.EncryptedPasswordBlob</c>: timestamp + the CMS-wrapped secret.</summary>
    public sealed class EncryptedPasswordBlob
    {
        public uint TimestampLower { get; set; }
        public uint TimestampUpper { get; set; }
        public uint Flags { get; set; }

        /// <summary>The embedded CMS <c>ContentInfo</c> (DER) — see <see cref="ParseCms"/>.</summary>
        public byte[] Blob { get; set; } = Array.Empty<byte>();

        public static EncryptedPasswordBlob Parse(byte[] raw, int offset = 0)
        {
            var c = new Cursor(raw, offset);
            var e = new EncryptedPasswordBlob
            {
                TimestampLower = c.U32(),
                TimestampUpper = c.U32(),
            };
            int length = (int)c.U32();
            e.Flags = c.U32();
            e.Blob = c.Take(length);
            return e;
        }
    }

    /// <summary>The fields lifted out of the CMS <c>EnvelopedData</c> wrapper.</summary>
    public sealed class CmsEnvelope
    {
        /// <summary>The serialized <see cref="KeyIdentifier"/> (KEKRecipientInfo.kekid.keyIdentifier).</summary>
        public byte[] KeyIdentifier { get; set; } = Array.Empty<byte>();

        /// <summary>The RFC 3394 AES-wrapped content-encryption key (KEKRecipientInfo.encryptedKey).</summary>
        public byte[] EncryptedKey { get; set; } = Array.Empty<byte>();

        /// <summary>The AES-GCM nonce / IV (contentEncryptionAlgorithm GCMParameters).</summary>
        public byte[] Nonce { get; set; } = Array.Empty<byte>();

        /// <summary>The AES-GCM ciphertext (encryptedContent, tag stripped off the end).</summary>
        public byte[] Ciphertext { get; set; } = Array.Empty<byte>();

        /// <summary>The trailing AES-GCM authentication tag (last 16 bytes of encryptedContent).</summary>
        public byte[] Tag { get; set; } = Array.Empty<byte>();
    }

    // ---------------------------------------------------------------------
    // CMS parse (ContentInfo -> EnvelopedData -> KEKRecipientInfo + GCM content)
    // ---------------------------------------------------------------------

    /// <summary>
    /// Parses the CMS <c>ContentInfo</c>/<c>EnvelopedData</c> that wraps a LAPS v2 / gMSA secret and
    /// extracts the recipient key identifier, the wrapped CEK, and the AES-256-GCM nonce/ciphertext/tag.
    /// </summary>
    public static CmsEnvelope ParseCms(byte[] cms)
    {
        var der = new Der(cms);
        // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT EnvelopedData }
        Der.Tlv contentInfo = der.Read(0x30);
        var ci = new Der(contentInfo.Content);
        ci.Read(0x06);                               // contentType (id-envelopedData)
        Der.Tlv explicit0 = ci.Read(0xA0);           // [0] EXPLICIT

        // EnvelopedData ::= SEQUENCE { version, recipientInfos SET, encryptedContentInfo SEQUENCE }
        var ed = new Der(explicit0.Content);
        Der.Tlv enveloped = ed.Read(0x30);
        var env = new Der(enveloped.Content);
        env.Read(0x02);                              // version
        Der.Tlv recipientInfos = env.Read(0x31);     // SET OF RecipientInfo
        Der.Tlv eci = env.Read(0x30);                // EncryptedContentInfo

        // RecipientInfo = KEKRecipientInfo ::= [2] IMPLICIT SEQUENCE { version, kekid, keyEncAlg, encryptedKey }
        var ris = new Der(recipientInfos.Content);
        Der.Tlv kekri = ris.Read(0xA2);
        var kr = new Der(kekri.Content);
        kr.Read(0x02);                               // version (4)
        Der.Tlv kekid = kr.Read(0x30);               // KEKIdentifier
        kr.Read(0x30);                               // keyEncryptionAlgorithm (AES-256 wrap)
        Der.Tlv encryptedKey = kr.Read(0x04);        // OCTET STRING

        // KEKIdentifier ::= SEQUENCE { keyIdentifier OCTET STRING, ... }
        var ki = new Der(kekid.Content);
        Der.Tlv keyIdentifier = ki.Read(0x04);

        // EncryptedContentInfo ::= SEQUENCE { contentType OID, contentEncAlg, [0] IMPLICIT encryptedContent }
        var ec = new Der(eci.Content);
        ec.Read(0x06);                               // contentType (id-data)
        Der.Tlv contentEncAlg = ec.Read(0x30);
        Der.Tlv encryptedContent = ec.Read(0x80);    // [0] IMPLICIT OCTET STRING (primitive)

        // contentEncryptionAlgorithm ::= SEQUENCE { OID aes256-GCM, GCMParameters SEQUENCE { nonce, icvLen } }
        var cea = new Der(contentEncAlg.Content);
        cea.Read(0x06);                              // id-aes256-GCM
        Der.Tlv gcmParams = cea.Read(0x30);
        var gp = new Der(gcmParams.Content);
        Der.Tlv nonce = gp.Read(0x04);

        byte[] content = encryptedContent.Content;
        if (content.Length < 16)
            throw new InvalidDataException("DPAPI-NG: AES-GCM encryptedContent shorter than its tag.");

        return new CmsEnvelope
        {
            KeyIdentifier = keyIdentifier.Content,
            EncryptedKey = encryptedKey.Content,
            Nonce = nonce.Content,
            Ciphertext = content[..^16],
            Tag = content[^16..],
        };
    }

    // ---------------------------------------------------------------------
    // KDF: SP800-108 counter mode (impacket SP800_108_Counter), HMAC-SHA512/256
    // ---------------------------------------------------------------------

    /// <summary>
    /// impacket <c>SP800_108_Counter</c> with an HMAC-SHA512 PRF (single derived key). Fixed input per
    /// block is <c>i(4 BE) || label || 0x00 || context || (keyLen*8)(4 BE)</c>; blocks are concatenated
    /// and truncated to <paramref name="keyLen"/>.
    /// </summary>
    public static byte[] Sp800108CounterHmacSha512(byte[] master, byte[] label, byte[] context, int keyLen)
        => Sp800108Counter(master, label, context, keyLen, useSha512: true);

    private static byte[] Sp800108Counter(byte[] master, byte[] label, byte[] context, int keyLen, bool useSha512)
    {
        byte[] lenEnc = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(lenEnc, (uint)(keyLen * 8));

        using HMAC hmac = useSha512 ? new HMACSHA512(master) : new HMACSHA256(master);
        var dk = new List<byte>(keyLen + 64);
        uint i = 1;
        while (dk.Count < keyLen)
        {
            byte[] ib = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(ib, i);

            var info = new List<byte>(ib.Length + label.Length + 1 + context.Length + 4);
            info.AddRange(ib);
            info.AddRange(label);
            info.Add(0x00);
            info.AddRange(context);
            info.AddRange(lenEnc);

            dk.AddRange(hmac.ComputeHash(info.ToArray()));
            if (i == 0xFFFFFFFF) throw new InvalidOperationException("Overflow in SP800-108 counter");
            i++;
        }
        return dk.GetRange(0, keyLen).ToArray();
    }

    private static byte[] Kdf(string hashAlgStr, byte[] secret, byte[] label, byte[] context, int length)
    {
        bool sha512 = !hashAlgStr.Contains("SHA256", StringComparison.Ordinal); // default SHA512, like impacket
        return Sp800108Counter(secret, label, context, length, useSha512: sha512);
    }

    private static byte[] ComputeKdfContext(byte[] keyGuid, int l0, int l1, int l2)
    {
        byte[] r = new byte[16 + 12];
        Array.Copy(keyGuid, 0, r, 0, 16);
        BinaryPrimitives.WriteInt32LittleEndian(r.AsSpan(16, 4), l0);
        BinaryPrimitives.WriteInt32LittleEndian(r.AsSpan(20, 4), l1);
        BinaryPrimitives.WriteInt32LittleEndian(r.AsSpan(24, 4), l2);
        return r;
    }

    // ---------------------------------------------------------------------
    // Key-tree descent + KEK (impacket compute_l2_key / compute_kek)
    // ---------------------------------------------------------------------

    /// <summary>
    /// impacket <c>compute_l2_key</c>: descends the GKDI key tree from the envelope's (L1Key, L2Key)
    /// down to the leaf named by <paramref name="keyId"/>, re-seeding the L1 and L2 chains as needed.
    /// </summary>
    public static byte[] ComputeL2Key(KeyIdentifier keyId, GroupKeyEnvelope gke)
    {
        int l1 = gke.L1Index;
        byte[] l1Key = gke.L1Key;
        int l2 = gke.L2Index;
        byte[] l2Key = gke.L2Key;

        bool reseedL2 = l2 == 31 || l1 != keyId.L1Index;
        string kdfParam = gke.HashName;

        if (l2 != 31 && l1 != keyId.L1Index)
            l1 -= 1;

        while (l1 != keyId.L1Index)
        {
            reseedL2 = true;
            l1 -= 1;
            l1Key = Kdf(kdfParam, l1Key, KdsServiceLabel,
                ComputeKdfContext(gke.RootKeyId, gke.L0Index, l1, -1), 64);
        }

        if (reseedL2)
        {
            l2 = 31;
            l2Key = Kdf(kdfParam, l1Key, KdsServiceLabel,
                ComputeKdfContext(gke.RootKeyId, gke.L0Index, l1, l2), 64);
        }

        while (l2 != keyId.L2Index)
        {
            l2 -= 1;
            l2Key = Kdf(kdfParam, l2Key, KdsServiceLabel,
                ComputeKdfContext(gke.RootKeyId, gke.L0Index, l1, l2), 64);
        }

        return l2Key;
    }

    /// <summary>
    /// impacket <c>compute_kek</c> for the offline <c>-root-key</c> (non-public-key) path: derives the
    /// 32-byte KEK = KDF(l2Key, "KDS service", <see cref="KeyIdentifier.Unknown"/>, 32). A public-key
    /// <paramref name="keyId"/> (the ECDH/FFC-DH key-agreement path) is not supported.
    /// </summary>
    public static byte[] ComputeKek(GroupKeyEnvelope gke, KeyIdentifier keyId)
    {
        if (keyId.IsPublicKey)
        {
            throw new NotSupportedException(
                "DPAPI-NG: public-key KeyIdentifier (ECDH/FFC-DH key agreement) is out of scope; " +
                "supply a KDS root key for the offline path.");
        }

        byte[] l2Key = ComputeL2Key(keyId, gke);
        byte[] kekSecret = l2Key;
        byte[] kekContext = keyId.Unknown;

        return Kdf(gke.HashName, kekSecret, KdsServiceLabel, kekContext, 32);
    }

    // ---------------------------------------------------------------------
    // AES key unwrap (RFC 3394, impacket aes_unwrap) + AES-256-GCM
    // ---------------------------------------------------------------------

    /// <summary>
    /// impacket <c>aes_unwrap</c> (RFC 3394 AES key unwrap with the default IV). Returns the unwrapped
    /// key, or null if the integrity check (the a6a6… AIV) fails.
    /// </summary>
    public static byte[]? AesUnwrap(byte[] wrappingKey, byte[] wrappedKey)
    {
        if (wrappedKey.Length % 8 != 0 || wrappedKey.Length < 16)
            throw new ArgumentException("Wrapped key must be a multiple of 8 bytes and at least 16 bytes.");

        var r = new List<byte[]>();
        for (int i = 0; i < wrappedKey.Length; i += 8)
            r.Add(wrappedKey[i..(i + 8)]);

        byte[] a = r[0];
        r.RemoveAt(0);
        int n = r.Count;

        using var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        aes.Key = wrappingKey;
        using ICryptoTransform dec = aes.CreateDecryptor();

        for (int j = 5; j >= 0; j--)
        {
            for (int i = n - 1; i >= 0; i--)
            {
                ulong aVal = BinaryPrimitives.ReadUInt64BigEndian(a);
                aVal ^= (ulong)((n * j) + i + 1);

                byte[] atr = new byte[16];
                BinaryPrimitives.WriteUInt64BigEndian(atr.AsSpan(0, 8), aVal);
                Array.Copy(r[i], 0, atr, 8, 8);

                byte[] b = dec.TransformFinalBlock(atr, 0, 16);
                a = b[..8];
                r[i] = b[8..];
            }
        }

        byte[] aiv = { 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6 };
        if (!a.AsSpan().SequenceEqual(aiv)) return null;

        var outp = new byte[n * 8];
        for (int i = 0; i < n; i++) Array.Copy(r[i], 0, outp, i * 8, 8);
        return outp;
    }

    /// <summary>impacket <c>unwrap_cek</c>: unwrap the CEK, throwing on failure.</summary>
    public static byte[] UnwrapCek(byte[] kek, byte[] encryptedCek)
        => AesUnwrap(kek, encryptedCek) ?? throw new CryptographicException("DPAPI-NG: could not unwrap CEK (wrong KEK).");

    /// <summary>
    /// impacket <c>decrypt_plaintext</c>: AES-256-GCM decrypt of the content with the CEK and nonce.
    /// The authentication tag (last 16 bytes of the CMS encryptedContent) is verified.
    /// </summary>
    public static byte[] DecryptPlaintextGcm(byte[] cek, byte[] nonce, byte[] ciphertext, byte[] tag)
    {
        byte[] plaintext = new byte[ciphertext.Length];
        using var gcm = new AesGcm(cek, tag.Length);
        gcm.Decrypt(nonce, ciphertext, tag, plaintext);
        return plaintext;
    }

    // ---------------------------------------------------------------------
    // High-level decrypt
    // ---------------------------------------------------------------------

    /// <summary>
    /// Faithful port of the impacket <c>dpapi_ng</c> decrypt flow: given an
    /// <c>EncryptedPasswordBlob</c> and the GKDI <c>GroupKeyEnvelope</c> (as returned by GKDI GetKey),
    /// recover the cleartext secret.
    /// </summary>
    public static byte[] DecryptWithGroupKey(byte[] encryptedPasswordBlob, byte[] groupKeyEnvelope)
    {
        EncryptedPasswordBlob epb = EncryptedPasswordBlob.Parse(encryptedPasswordBlob);
        CmsEnvelope cms = ParseCms(epb.Blob);
        KeyIdentifier keyId = KeyIdentifier.Parse(cms.KeyIdentifier);
        GroupKeyEnvelope gke = GroupKeyEnvelope.Parse(groupKeyEnvelope);
        return DecryptCore(cms, keyId, gke);
    }

    /// <summary>
    /// Offline <c>-root-key</c> path: given an <c>EncryptedPasswordBlob</c> and the KDS root-key
    /// material for the leaf named by the blob's <see cref="KeyIdentifier"/> (the L2 seed the DC would
    /// return), build the equivalent leaf envelope and recover the cleartext. The supplied
    /// <paramref name="rootKey"/> is used as the L2 key with the blob's own L0/L1/L2 indices, so no
    /// further tree descent is needed; multi-level envelopes should use <see cref="DecryptWithGroupKey"/>.
    /// </summary>
    public static byte[] Decrypt(byte[] encryptedPasswordBlob, byte[] rootKey)
    {
        EncryptedPasswordBlob epb = EncryptedPasswordBlob.Parse(encryptedPasswordBlob);
        CmsEnvelope cms = ParseCms(epb.Blob);
        KeyIdentifier keyId = KeyIdentifier.Parse(cms.KeyIdentifier);

        var gke = new GroupKeyEnvelope
        {
            L0Index = keyId.L0Index,
            L1Index = keyId.L1Index,
            L2Index = keyId.L2Index,
            RootKeyId = keyId.RootKeyId,
            HashName = "SHA512\0",
            L2Key = rootKey,
            L1Key = Array.Empty<byte>(),
        };
        return DecryptCore(cms, keyId, gke);
    }

    private static byte[] DecryptCore(CmsEnvelope cms, KeyIdentifier keyId, GroupKeyEnvelope gke)
    {
        byte[] kek = ComputeKek(gke, keyId);
        byte[] cek = UnwrapCek(kek, cms.EncryptedKey);
        return DecryptPlaintextGcm(cek, cms.Nonce, cms.Ciphertext, cms.Tag);
    }

    // ---------------------------------------------------------------------
    // Minimal readers
    // ---------------------------------------------------------------------

    private struct Cursor
    {
        private readonly byte[] _buf;
        private int _p;
        public Cursor(byte[] buf, int offset) { _buf = buf; _p = offset; }

        public uint U32()
        {
            uint v = BinaryPrimitives.ReadUInt32LittleEndian(_buf.AsSpan(_p, 4));
            _p += 4;
            return v;
        }

        public byte[] Take(int n)
        {
            byte[] b = _buf[_p..(_p + n)];
            _p += n;
            return b;
        }
    }

    /// <summary>A minimal DER TLV reader: reads length-delimited tag/length/value triples in order.</summary>
    private sealed class Der
    {
        public readonly struct Tlv
        {
            public byte Tag { get; init; }
            public byte[] Content { get; init; }
        }

        private readonly byte[] _buf;
        private int _p;

        public Der(byte[] buf) { _buf = buf; _p = 0; }

        public Tlv Read(byte expectedTag)
        {
            if (_p >= _buf.Length)
                throw new InvalidDataException("DER: unexpected end of data.");
            byte tag = _buf[_p++];
            if (tag != expectedTag)
                throw new InvalidDataException($"DER: expected tag 0x{expectedTag:x2} but found 0x{tag:x2}.");

            int len = ReadLength();
            if (_p + len > _buf.Length)
                throw new InvalidDataException("DER: length exceeds buffer.");
            byte[] content = _buf[_p..(_p + len)];
            _p += len;
            return new Tlv { Tag = tag, Content = content };
        }

        private int ReadLength()
        {
            byte first = _buf[_p++];
            if ((first & 0x80) == 0) return first;
            int numBytes = first & 0x7f;
            if (numBytes == 0 || numBytes > 4)
                throw new InvalidDataException("DER: unsupported length encoding.");
            int len = 0;
            for (int i = 0; i < numBytes; i++) len = (len << 8) | _buf[_p++];
            return len;
        }
    }
}
