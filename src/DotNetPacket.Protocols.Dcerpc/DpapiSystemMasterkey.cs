namespace DotNetPacket.Protocols.Dcerpc;

/// <summary>
/// Offline DPAPI <em>system</em> (machine) masterkey decryption, ported from impacket's
/// <c>impacket/dpapi.py</c> + <c>examples/dpapi.py</c> MASTERKEY action, the branch driven by the
/// <c>DPAPI_SYSTEM</c> machine/user keys (the <c>-system</c>/<c>-security</c> path) rather than a
/// user SID+password. Given a system masterkey file and one of the two 20-byte keys carried by the
/// <c>DPAPI_SYSTEM</c> LSA secret, this decrypts the file to its 64-byte master key.
/// </summary>
/// <remarks>
/// <para>
/// In impacket's example, when no SID is supplied the DPAPI_SYSTEM key is fed <em>directly</em> as
/// the <c>key</c> argument of <c>MasterKey.decrypt(key)</c> — there is no SID+password
/// <c>deriveKeysFromUser</c> step: the raw 20-byte machine (or user) key <em>is</em> the pre-key.
/// Inside <c>MasterKey.decrypt</c> that key is the passphrase for the MS XOR-chaining KDF and the
/// HMAC key for the integrity check — exactly impacket's user-masterkey path, so this class is pure
/// orchestration over <see cref="DpapiCrypto.ExtractMasterKeyBlob"/> and
/// <see cref="DpapiCrypto.DecryptMasterKey"/>.
/// </para>
/// <para>
/// The 20-byte machine/user keys come from the <c>DPAPI_SYSTEM</c> LSA secret
/// (<see cref="LsaSecretCrypto.DecodeDpapiSystem"/>). Decrypt-only and fully offline: it operates on
/// a masterkey file you already have (e.g. from <c>%WINDIR%\System32\Microsoft\Protect\S-1-5-18\</c>),
/// so a SOC can observe and detect machine-DPAPI secret extraction.
/// </para>
/// </remarks>
public static class DpapiSystemMasterkey
{
    /// <summary>
    /// Decrypts a system masterkey file with a single DPAPI_SYSTEM key (machine or user), returning
    /// the 64-byte master key, or <c>null</c> if the HMAC integrity check fails (wrong key). This is
    /// impacket's <c>MasterKey(data).decrypt(dpapiSystem['MachineKey'])</c> with the raw 20-byte key.
    /// </summary>
    /// <param name="masterKeyFileBytes">The raw masterkey file (128-byte header + MasterKey blob).</param>
    /// <param name="dpapiSystemKey">The 20-byte DPAPI_SYSTEM machine or user key, used directly.</param>
    public static byte[]? Decrypt(byte[] masterKeyFileBytes, byte[] dpapiSystemKey)
    {
        if (masterKeyFileBytes is null)
        {
            throw new ArgumentNullException(nameof(masterKeyFileBytes));
        }
        if (dpapiSystemKey is null)
        {
            throw new ArgumentNullException(nameof(dpapiSystemKey));
        }

        byte[] mkBlob = DpapiCrypto.ExtractMasterKeyBlob(masterKeyFileBytes);
        return DpapiCrypto.DecryptMasterKey(mkBlob, dpapiSystemKey);
    }

    /// <summary>
    /// Mirrors impacket's example order for the no-SID system path: try the DPAPI_SYSTEM
    /// <paramref name="userKey"/> first, then the <paramref name="machineKey"/>, returning the first
    /// 64-byte master key whose HMAC check passes (and which key matched), or <c>null</c> for both.
    /// </summary>
    /// <param name="masterKeyFileBytes">The raw masterkey file (128-byte header + MasterKey blob).</param>
    /// <param name="machineKey">The 20-byte DPAPI_SYSTEM machine key.</param>
    /// <param name="userKey">The 20-byte DPAPI_SYSTEM user key.</param>
    public static (byte[]? MasterKey, SystemKeyKind Matched) DecryptWithSystemKeys(
        byte[] masterKeyFileBytes, byte[] machineKey, byte[] userKey)
    {
        byte[]? withUser = Decrypt(masterKeyFileBytes, userKey);
        if (withUser is not null)
        {
            return (withUser, SystemKeyKind.User);
        }

        byte[]? withMachine = Decrypt(masterKeyFileBytes, machineKey);
        if (withMachine is not null)
        {
            return (withMachine, SystemKeyKind.Machine);
        }

        return (null, SystemKeyKind.None);
    }

    /// <summary>Which DPAPI_SYSTEM key decrypted a system masterkey file.</summary>
    public enum SystemKeyKind
    {
        /// <summary>Neither key passed the HMAC check.</summary>
        None = 0,

        /// <summary>The DPAPI_SYSTEM user key decrypted the masterkey.</summary>
        User = 1,

        /// <summary>The DPAPI_SYSTEM machine key decrypted the masterkey.</summary>
        Machine = 2,
    }
}
