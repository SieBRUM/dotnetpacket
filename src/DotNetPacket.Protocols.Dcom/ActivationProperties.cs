using DotNetPacket.Core;

namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// The DCOM activation-properties BLOB (MS-DCOM 2.2.22) carried in a <c>RemoteCreateInstance</c> /
/// <c>RemoteGetClassObject</c> request's <c>pActProperties</c>. It is a custom-marshalled OBJREF
/// (CLSID_ActivationPropertiesIn) wrapping an ACTIVATION_BLOB: a CustomHeader (the property CLSID list
/// and per-property sizes) followed by the four TypeSerialization1-wrapped property structures
/// (InstantiationInfo, ActivationContextInfo, ServerLocationInfo, ScmRequestInfo), each padded to an
/// 8-byte multiple with 0xFA (LocationInfo excepted). Port of impacket
/// <c>dcomrt.IRemoteSCMActivator.RemoteCreateInstance</c>'s blob assembly.
///
/// Byte-for-byte identical to impacket's blob except for the NDR referent ids: impacket emits the
/// low word of each referent from uninitialized memory (a non-deterministic, impacket-specific
/// value put on the wire), whereas this port emits clean sequential Windows-style referent ids
/// (0x00020000, 0x00020004, …). See docs/WIRE_DIFF.md.
/// </summary>
public static class ActivationProperties
{
    /// <summary>First NDR referent id; subsequent ids increment by 4 within a marshalling scope.</summary>
    public const uint FirstReferent = 0x00020000;

    /// <summary>Builds the <c>pActProperties</c> OBJREF_CUSTOM bytes for activating <paramref name="classId"/>
    /// requesting the single interface <paramref name="iid"/>.</summary>
    public static byte[] BuildCreateInstanceProperties(Guid classId, Guid iid)
    {
        byte[] instantiation = WrapAndPad(BuildInstantiationInfo(classId, iid), out int instSize);
        byte[] activationCtx = WrapAndPad(BuildActivationContextInfo(), out int ctxSize);
        byte[] location = TypeSerialization1.Wrap(BuildLocationInfo()); // not padded
        int locSize = location.Length;
        byte[] scm = WrapAndPad(BuildScmRequestInfo(), out int scmSize);

        var props = new ByteWriter(ByteOrder.Little);
        props.WriteBytes(instantiation);
        props.WriteBytes(activationCtx);
        props.WriteBytes(location);
        props.WriteBytes(scm);
        byte[] property = props.ToArray();

        int[] sizes = { instSize, ctxSize, locSize, scmSize };
        byte[] customHeader = BuildCustomHeader(sizes);

        // ACTIVATION_BLOB: dwSize + dwReserved + CustomHeader + Property
        var blob = new ByteWriter(ByteOrder.Little);
        uint dwSize = (uint)(customHeader.Length + property.Length);
        blob.WriteUInt32(dwSize);
        blob.WriteUInt32(0); // dwReserved
        blob.WriteBytes(customHeader);
        blob.WriteBytes(property);
        byte[] objectData = blob.ToArray();

        // OBJREF_CUSTOM wrapping the blob.
        var w = new ByteWriter(ByteOrder.Little);
        w.WriteUInt32(DcomConstants.ObjRefSignature);        // MEOW
        w.WriteUInt32(DcomConstants.FlagsObjRefCustom);      // flags = CUSTOM
        w.WriteBytes(DcomConstants.IID_IActivationPropertiesIn.ToByteArray());
        w.WriteBytes(DcomConstants.CLSID_ActivationPropertiesIn.ToByteArray());
        w.WriteUInt32(0);                                    // cbExtension
        w.WriteUInt32((uint)(objectData.Length + 8));        // ObjectReferenceSize
        w.WriteBytes(objectData);
        return w.ToArray();
    }

    private static byte[] BuildCustomHeader(int[] sizes)
    {
        // totalSize/headerSize are back-patched once the full lengths are known.
        var body = new ByteWriter(ByteOrder.Little);
        body.WriteUInt32(0);                                  // totalSize (patched)
        body.WriteUInt32(0);                                  // headerSize (patched)
        body.WriteUInt32(0);                                  // dwReserved
        body.WriteUInt32(DcomConstants.DestCtxDifferentMachine); // destCtx = 2
        body.WriteUInt32((uint)sizes.Length);                 // cIfs
        body.WriteBytes(Guid.Empty.ToByteArray());            // classInfoClsid (NULL)
        body.WriteUInt32(FirstReferent);                      // pclsid referent
        body.WriteUInt32(FirstReferent + 4);                  // pSizes referent
        body.WriteUInt32(0);                                  // pdwReserved (NULL)
        // deferred: pclsid array
        body.WriteUInt32((uint)sizes.Length);                 // MaxCount
        body.WriteBytes(DcomConstants.CLSID_InstantiationInfo.ToByteArray());
        body.WriteBytes(DcomConstants.CLSID_ActivationContextInfo.ToByteArray());
        body.WriteBytes(DcomConstants.CLSID_ServerLocationInfo.ToByteArray());
        body.WriteBytes(DcomConstants.CLSID_ScmRequestInfo.ToByteArray());
        // deferred: pSizes array
        body.WriteUInt32((uint)sizes.Length);                 // MaxCount
        foreach (int s in sizes)
        {
            body.WriteUInt32((uint)s);
        }

        byte[] bodyBytes = body.ToArray();
        byte[] wrapped = TypeSerialization1.Wrap(bodyBytes);

        // headerSize = full CustomHeader length (prefix + body); totalSize is the whole ACTIVATION_BLOB
        // size, patched by the caller via dwSize — impacket sets CustomHeader.totalSize = dwSize.
        uint headerSize = (uint)wrapped.Length;
        int sum = 0;
        foreach (int s in sizes)
        {
            sum += s;
        }

        uint totalSize = (uint)(wrapped.Length + sum);
        PatchUInt32(wrapped, TypeSerialization1.PrefixLength + 0, totalSize);  // totalSize
        PatchUInt32(wrapped, TypeSerialization1.PrefixLength + 4, headerSize); // headerSize
        return wrapped;
    }

    private static byte[] BuildInstantiationInfo(Guid classId, Guid iid)
    {
        var w = new ByteWriter(ByteOrder.Little);
        w.WriteBytes(classId.ToByteArray()); // classId
        w.WriteUInt32(0);                     // classCtx
        w.WriteUInt32(0);                     // actvflags
        w.WriteInt32(0);                      // fIsSurrogate
        w.WriteUInt32(1);                     // cIID
        w.WriteUInt32(0);                     // instFlag
        w.WriteUInt32(FirstReferent);         // pIID referent
        w.WriteUInt32(0);                     // thisSize (impacket marshals before setting it; 0 on wire)
        w.WriteUInt16(DcomConstants.ComVersionMajor); // clientCOMVersion.major
        w.WriteUInt16(DcomConstants.ComVersionMinor); // clientCOMVersion.minor
        // deferred pIID array
        w.WriteUInt32(1);                     // MaxCount
        w.WriteBytes(iid.ToByteArray());      // IID
        return w.ToArray();
    }

    private static byte[] BuildActivationContextInfo()
    {
        var w = new ByteWriter(ByteOrder.Little);
        w.WriteInt32(0);  // clientOK
        w.WriteInt32(0);  // bReserved1
        w.WriteUInt32(0); // dwReserved1
        w.WriteUInt32(0); // dwReserved2
        w.WriteUInt32(0); // pIFDClientCtx (NULL)
        w.WriteUInt32(0); // pIFDPrototypeCtx (NULL)
        return w.ToArray();
    }

    private static byte[] BuildLocationInfo()
    {
        var w = new ByteWriter(ByteOrder.Little);
        w.WriteUInt32(0); // machineName (NULL)
        w.WriteUInt32(0); // processId
        w.WriteUInt32(0); // apartmentId
        w.WriteUInt32(0); // contextId
        return w.ToArray();
    }

    private static byte[] BuildScmRequestInfo()
    {
        var w = new ByteWriter(ByteOrder.Little);
        w.WriteUInt32(0);             // pdwReserved (NULL)
        w.WriteUInt32(FirstReferent); // remoteRequest referent
        // deferred customREMOTE_REQUEST_SCM_INFO
        w.WriteUInt32(0);             // ClientImpLevel
        w.WriteUInt16(1);             // cRequestedProtseqs
        w.WriteUInt16(0xAAAA);        // NDR alignment pad before the 4-byte pointer (impacket's filler)
        w.WriteUInt32(FirstReferent + 4); // pRequestedProtseqs referent
        // deferred PUSHORT array
        w.WriteUInt32(1);             // MaxCount
        w.WriteUInt16(DcomConstants.TowerIdDodTcp); // protseq 7 (ncacn_ip_tcp)
        return w.ToArray();
    }

    /// <summary>Parses a RemoteCreateInstance / RemoteGetClassObject response's <c>ppActProperties</c>
    /// OBJREF_CUSTOM bytes into an <see cref="ActivationResult"/>. Walks ACTIVATION_BLOB -> CustomHeader
    /// (for the pSizes split) -> PropsOutInfo (pSizes[0], the activated interface OBJREF) + ScmReplyInfo
    /// (pSizes[1], the OXID/IPID/bindings). Mirrors impacket's reply processing.</summary>
    public static ActivationResult ParseResponse(byte[] objrefCustom)
    {
        var r = new ByteReader(objrefCustom, ByteOrder.Little);
        if (r.ReadUInt32() != DcomConstants.ObjRefSignature)
        {
            throw new InvalidDataException("activation response: bad OBJREF signature");
        }

        r.ReadUInt32();        // flags (CUSTOM)
        r.ReadBytes(16);       // iid
        r.ReadBytes(16);       // clsid
        r.ReadUInt32();        // cbExtension
        r.ReadUInt32();        // ObjectReferenceSize
        int blobStart = r.Position;

        // ACTIVATION_BLOB
        r.ReadUInt32();        // dwSize
        r.ReadUInt32();        // dwReserved
        int customHeaderStart = r.Position;
        uint headerSize = ParseCustomHeaderSizes(r, out int[] sizes);

        // Property begins right after the CustomHeader (length = headerSize, from the blob start + 8).
        int propertyStart = blobStart + 8 + (int)headerSize;
        int propsOutStart = propertyStart;
        int scmReplyStart = propertyStart + sizes[0];

        ObjRef interfaceObjRef = ParsePropsOut(objrefCustom, propsOutStart);
        (ulong oxid, Guid ipid, uint authnHint, ComVersion ver, DualStringArray bindings) =
            ParseScmReply(objrefCustom, scmReplyStart);

        _ = customHeaderStart;
        return new ActivationResult
        {
            Oxid = oxid,
            IpidRemUnknown = ipid,
            AuthnHint = authnHint,
            ServerVersion = ver,
            OxidBindings = bindings,
            InterfaceObjRef = interfaceObjRef,
        };
    }

    private static uint ParseCustomHeaderSizes(ByteReader r, out int[] sizes)
    {
        uint objBufLen = TypeSerialization1.ReadPrefix(r);
        int bodyStart = r.Position;
        r.ReadUInt32();                 // totalSize
        uint headerSize = r.ReadUInt32();
        r.ReadUInt32();                 // dwReserved
        r.ReadUInt32();                 // destCtx
        uint cIfs = r.ReadUInt32();
        r.ReadBytes(16);                // classInfoClsid
        r.ReadUInt32();                 // pclsid referent
        uint pSizesRef = r.ReadUInt32();
        r.ReadUInt32();                 // pdwReserved
        // deferred pclsid array
        uint pclsidMax = r.ReadUInt32();
        r.ReadBytes((int)pclsidMax * 16);
        // deferred pSizes array
        if (pSizesRef != 0)
        {
            uint pSizesMax = r.ReadUInt32();
            sizes = new int[pSizesMax];
            for (int i = 0; i < pSizesMax; i++)
            {
                sizes[i] = (int)r.ReadUInt32();
            }
        }
        else
        {
            sizes = Array.Empty<int>();
        }

        _ = objBufLen;
        _ = bodyStart;
        _ = cIfs;
        return headerSize;
    }

    private static (ulong, Guid, uint, ComVersion, DualStringArray) ParseScmReply(byte[] buffer, int start)
    {
        var r = new ByteReader(buffer, ByteOrder.Little) { Position = start };
        TypeSerialization1.ReadPrefix(r);
        r.ReadUInt32();                   // pdwReserved
        r.ReadUInt32();                   // remoteReply referent
        ulong oxid = r.ReadUInt64();
        r.ReadUInt32();                   // pdsaOxidBindings referent
        var ipid = new Guid(r.ReadBytes(16));
        uint authnHint = r.ReadUInt32();
        var ver = ComVersion.Parse(r);
        // deferred DUALSTRINGARRAY: NDR conformant MaxCount then the struct.
        var bindings = new DualStringArray();
        if (r.Remaining >= 8)
        {
            r.ReadUInt32();               // MaxCount
            bindings = DualStringArray.Parse(r);
        }

        return (oxid, ipid, authnHint, ver, bindings);
    }

    private static ObjRef ParsePropsOut(byte[] buffer, int start)
    {
        var r = new ByteReader(buffer, ByteOrder.Little) { Position = start };
        TypeSerialization1.ReadPrefix(r);
        uint cIfs = r.ReadUInt32();
        uint piidRef = r.ReadUInt32();
        uint phresultsRef = r.ReadUInt32();
        uint ppIntfRef = r.ReadUInt32();
        // deferred piid array
        if (piidRef != 0)
        {
            uint max = r.ReadUInt32();
            r.ReadBytes((int)max * 16);
        }

        // deferred phresults array
        if (phresultsRef != 0)
        {
            uint max = r.ReadUInt32();
            r.ReadBytes((int)max * 4);
        }

        // deferred ppIntfData: conformant array of PMInterfacePointer (pointers).
        // NDR layout: MaxCount, then MaxCount referent pointers, then the deferred
        // MInterfacePointer bodies for each non-null referent.
        if (ppIntfRef == 0)
        {
            return new ObjRef();
        }

        uint arrayMax = r.ReadUInt32();
        var refs = new uint[arrayMax];
        for (int i = 0; i < (int)arrayMax; i++)
            refs[i] = r.ReadUInt32();

        for (int i = 0; i < (int)arrayMax; i++)
        {
            if (refs[i] == 0) continue;
            uint abMaxCount = r.ReadUInt32(); // conformant size of abData
            uint ulCntData = r.ReadUInt32();
            byte[] abData = r.ReadBytes((int)ulCntData);
            _ = abMaxCount;
            if (i == 0)
            {
                return ObjRef.Parse(new ByteReader(abData, ByteOrder.Little));
            }
        }

        return new ObjRef();
    }

    private static byte[] WrapAndPad(byte[] body, out int paddedSize)
    {
        byte[] wrapped = TypeSerialization1.Wrap(body);
        int pad = (8 - (wrapped.Length % 8)) % 8;
        paddedSize = wrapped.Length + pad;
        if (pad == 0)
        {
            return wrapped;
        }

        var w = new ByteWriter(ByteOrder.Little);
        w.WriteBytes(wrapped);
        for (int i = 0; i < pad; i++)
        {
            w.WriteByte(DcomConstants.ActivationPropertyPad); // 0xFA
        }

        return w.ToArray();
    }

    private static void PatchUInt32(byte[] buffer, int offset, uint value)
    {
        buffer[offset] = (byte)value;
        buffer[offset + 1] = (byte)(value >> 8);
        buffer[offset + 2] = (byte)(value >> 16);
        buffer[offset + 3] = (byte)(value >> 24);
    }
}
