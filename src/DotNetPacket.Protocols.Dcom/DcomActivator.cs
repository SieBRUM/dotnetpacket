using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// IRemoteSCMActivator (MS-DCOM 3.1.2.5.2.3) request builder: <c>RemoteCreateInstance</c> (opnum 4)
/// and <c>RemoteGetClassObject</c> (opnum 3). The request carries ORPCTHIS (flags=1), a NULL
/// <c>pUnkOuter</c>, and <c>pActProperties</c> — an MInterfacePointer wrapping the activation blob
/// (<see cref="ActivationProperties"/>). Port of impacket
/// <c>dcomrt.IRemoteSCMActivator.RemoteCreateInstance</c> / <c>RemoteGetClassObject</c>.
/// </summary>
public static class DcomActivator
{
    public const ushort OpnumRemoteGetClassObject = 3;
    public const ushort OpnumRemoteCreateInstance = 4;

    /// <summary>Referent id for the (non-NULL) pActProperties pointer — a clean Windows-style value,
    /// where impacket emits an uninitialized-memory low word.</summary>
    public const uint ActPropertiesReferent = 0x00020000;

    /// <summary>Builds the RemoteCreateInstance (opnum 4) request stub for activating
    /// <paramref name="classId"/> / <paramref name="iid"/>. <paramref name="orpcThis"/> supplies the
    /// per-call causality id (a fresh one is generated when null).</summary>
    public static byte[] BuildRemoteCreateInstanceRequest(Guid classId, Guid iid, OrpcThis? orpcThis = null)
    {
        orpcThis ??= new OrpcThis { Flags = 1 };
        byte[] blob = ActivationProperties.BuildCreateInstanceProperties(classId, iid);

        var w = new ByteWriter(ByteOrder.Little);
        orpcThis.PackInto(w);     // ORPCthis (flags=1)
        w.WriteUInt32(0);         // pUnkOuter (NULL)
        WriteActProperties(w, blob);
        return w.ToArray();
    }

    /// <summary>Builds the RemoteGetClassObject (opnum 3) request stub (no pUnkOuter).</summary>
    public static byte[] BuildRemoteGetClassObjectRequest(Guid classId, Guid iid, OrpcThis? orpcThis = null)
    {
        orpcThis ??= new OrpcThis { Flags = 1 };
        byte[] blob = ActivationProperties.BuildCreateInstanceProperties(classId, iid);

        var w = new ByteWriter(ByteOrder.Little);
        orpcThis.PackInto(w);
        WriteActProperties(w, blob);
        return w.ToArray();
    }

    private static void WriteActProperties(ByteWriter w, byte[] blob)
    {
        // pActProperties: unique pointer referent, then MInterfacePointer {MaxCount, ulCntData, abData}.
        w.WriteUInt32(ActPropertiesReferent); // referent (non-NULL)
        w.WriteUInt32((uint)blob.Length);     // conformant MaxCount for abData
        w.WriteUInt32((uint)blob.Length);     // ulCntData
        w.WriteBytes(blob);                   // abData (the activation OBJREF_CUSTOM)
    }
}
