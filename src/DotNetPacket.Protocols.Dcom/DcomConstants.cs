namespace DotNetPacket.Protocols.Dcom;

/// <summary>
/// MS-DCOM constants: the activation/ORPC interface IIDs, activation-property CLSIDs, OBJREF flags
/// and the MEOW signature. Values from impacket's <c>dcerpc.v5.dcomrt</c> (and [MS-DCOM]); the
/// activation substrate underneath MS-WMI (wmiexec / wmiquery / dcomexec).
/// </summary>
public static class DcomConstants
{
    // --- interface IIDs (abstract-syntax UUIDs, version 0.0) -------------------------------------
    public static readonly Guid IID_IObjectExporter = new("99fcfec4-5260-101b-bbcb-00aa0021347a");
    public static readonly Guid IID_IRemoteSCMActivator = new("000001a0-0000-0000-c000-000000000046");
    public static readonly Guid IID_IActivation = new("4d9f4ab8-7d1c-11cf-861e-0020af6e7c57");
    public static readonly Guid IID_IRemUnknown = new("00000131-0000-0000-c000-000000000046");
    public static readonly Guid IID_IRemUnknown2 = new("00000143-0000-0000-c000-000000000046");
    public static readonly Guid IID_IActivationPropertiesIn = new("000001a2-0000-0000-c000-000000000046");
    public static readonly Guid IID_IActivationPropertiesOut = new("000001a3-0000-0000-c000-000000000046");
    public static readonly Guid IID_IUnknown = new("00000000-0000-0000-c000-000000000046");
    public static readonly Guid IID_IClassFactory = new("00000001-0000-0000-c000-000000000046");

    /// <summary>IDispatch (OLE automation) IID — the interface dcomexec drives for ExecuteShellCommand.</summary>
    public static readonly Guid IID_IDispatch = new("00020400-0000-0000-c000-000000000046");

    /// <summary>MMC20.Application CLSID — dcomexec's default DCOM exec object (impacket dcomexec.py).</summary>
    public static readonly Guid CLSID_MMC20Application = new("49b2791a-b1ae-4c90-9b8e-e860ba07f889");

    // --- activation-property CLSIDs --------------------------------------------------------------
    public static readonly Guid CLSID_InstantiationInfo = new("000001ab-0000-0000-c000-000000000046");
    public static readonly Guid CLSID_ActivationContextInfo = new("000001a5-0000-0000-c000-000000000046");
    public static readonly Guid CLSID_ServerLocationInfo = new("000001a4-0000-0000-c000-000000000046");
    public static readonly Guid CLSID_ScmRequestInfo = new("000001aa-0000-0000-c000-000000000046");
    public static readonly Guid CLSID_InstanceInfo = new("000001ad-0000-0000-c000-000000000046");
    public static readonly Guid CLSID_SecurityInfo = new("000001a6-0000-0000-c000-000000000046");
    public static readonly Guid CLSID_SpecialSystemProperties = new("000001b9-0000-0000-c000-000000000046");
    public static readonly Guid CLSID_ScmReplyInfo = new("000001b6-0000-0000-c000-000000000046");
    public static readonly Guid CLSID_ActivationPropertiesIn = new("00000338-0000-0000-c000-000000000046");
    public static readonly Guid CLSID_ActivationPropertiesOut = new("00000339-0000-0000-c000-000000000046");
    public static readonly Guid CLSID_PropsOutInfo = new("00000339-0000-0000-c000-000000000046");

    // --- OBJREF flags / signature ----------------------------------------------------------------
    /// <summary>OBJREF signature "MEOW" (0x574F454D little-endian).</summary>
    public const uint ObjRefSignature = 0x574F454D;

    public const uint FlagsObjRefStandard = 0x1;
    public const uint FlagsObjRefHandler = 0x2;
    public const uint FlagsObjRefCustom = 0x4;
    public const uint FlagsObjRefExtended = 0x8;

    /// <summary>STDOBJREF flag: suppress automatic pinging (SORF_NOPING).</summary>
    public const uint SorfNoPing = 0x1000;

    // --- misc ------------------------------------------------------------------------------------
    /// <summary>TOWER protocol id for ncacn_ip_tcp (DOD TCP).</summary>
    public const ushort TowerIdDodTcp = 0x0007;

    public const ushort MaxRequestedInterfaces = 0x8000;
    public const ushort MaxRequestedProtseqs = 0x8000;

    // RPC authentication levels / services used by DCOM.
    public const byte RpcCAuthnLevelPktIntegrity = 5;
    public const byte RpcCAuthnLevelPktPrivacy = 6;
    public const byte RpcCAuthnWinnt = 0x0A;
    public const byte RpcCAuthnGssNegotiate = 9;

    /// <summary>COMVERSION default advertised by a modern client: 5.7.</summary>
    public const ushort ComVersionMajor = 5;
    public const ushort ComVersionMinor = 7;

    /// <summary>destCtx used in the activation CustomHeader (MSHCTX_DIFFERENTMACHINE = 2).</summary>
    public const uint DestCtxDifferentMachine = 2;

    /// <summary>Filler byte impacket uses to pad each activation property to an 8-byte multiple.</summary>
    public const byte ActivationPropertyPad = 0xFA;
}
