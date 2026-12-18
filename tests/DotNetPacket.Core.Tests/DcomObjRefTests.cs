using DotNetPacket.Core;
using DotNetPacket.Protocols.Dcom;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// DCOM marshalling substrate (MS-DCOM): OBJREF / STDOBJREF / DUALSTRINGARRAY / MInterfacePointer.
/// The STRINGBINDING and SECURITYBINDING byte fragments are asserted against stock impacket
/// (<c>dcomrt.STRINGBINDING</c> / <c>SECURITYBINDING</c> <c>getData()</c>); the composite
/// DUALSTRINGARRAY inner layout follows [MS-DCOM] 2.2.19.1. Lab/sample values only.
/// </summary>
public class DcomObjRefTests
{
    // impacket dcomrt.STRINGBINDING(wTowerId=7, aNetworkAddr='HOST[49152]\0').getData()
    private const string StringBindingHex =
        "070048004f00530054005b00340039003100350032005d000000";

    // impacket dcomrt.SECURITYBINDING(wAuthnSvc=9, Reserved=0xffff, aPrincName='HOST\0').getData()
    private const string SecurityBindingHex = "0900ffff48004f00530054000000";

    [Fact]
    public void DualStringArray_InnerLayout_MatchesTheImpacketFragmentsAndSpec()
    {
        var dsa = new DualStringArray
        {
            StringBindings = new[] { new StringBinding(7, "HOST[49152]") },
            SecurityBindings = new[] { new SecurityBinding(9, 0xffff, "HOST") },
        };

        byte[] packed = dsa.Pack();
        string hex = Convert.ToHexString(packed).ToLowerInvariant();

        // wNumEntries=22 (0x16), wSecurityOffset=14 (0x0e), then the string section (STRINGBINDING +
        // WIDESTR NUL already included + a 0x0000 section terminator) then the security section.
        string expected =
            "16000e00" +
            StringBindingHex + "0000" +
            SecurityBindingHex + "0000";
        Assert.Equal(expected, hex);
    }

    [Fact]
    public void DualStringArray_RoundTrips_EveryBinding()
    {
        var dsa = new DualStringArray
        {
            StringBindings = new[]
            {
                new StringBinding(7, "VM[49668]"),
                new StringBinding(7, "vm.lab.local[49668]"),
            },
            SecurityBindings = new[]
            {
                new SecurityBinding(9, 0xffff, "cifs/vm.lab.local"),
                new SecurityBinding(10, 0, string.Empty),
            },
        };

        DualStringArray back = DualStringArray.Parse(new ByteReader(dsa.Pack(), ByteOrder.Little));

        Assert.Equal(2, back.StringBindings.Count);
        Assert.Equal(7, back.StringBindings[0].TowerId);
        Assert.Equal("VM[49668]", back.StringBindings[0].NetworkAddr);
        Assert.Equal("vm.lab.local[49668]", back.StringBindings[1].NetworkAddr);
        Assert.Equal(2, back.SecurityBindings.Count);
        Assert.Equal(9, back.SecurityBindings[0].AuthnSvc);
        Assert.Equal((ushort)0xffff, back.SecurityBindings[0].Reserved);
        Assert.Equal("cifs/vm.lab.local", back.SecurityBindings[0].PrincipalName);
        Assert.Equal(10, back.SecurityBindings[1].AuthnSvc);
    }

    [Fact]
    public void DualStringArray_SelectTcpBinding_PrefersTheMatchingHost()
    {
        var dsa = new DualStringArray
        {
            StringBindings = new[]
            {
                new StringBinding(7, "VM[49668]"),
                new StringBinding(7, "192.168.1.10[49668]"),
            },
        };

        Assert.Equal("192.168.1.10[49668]", dsa.SelectTcpBinding("192.168.1.10"));
        Assert.Equal("VM[49668]", dsa.SelectTcpBinding("VM"));
        Assert.Equal("VM[49668]", dsa.SelectTcpBinding(null)); // first tower-7 when no target
        Assert.Null(new DualStringArray().SelectTcpBinding("anything"));
    }

    [Fact]
    public void StdObjRef_RoundTripsTheOxidOidIpidTriple()
    {
        var std = new StdObjRef
        {
            Flags = DcomConstants.SorfNoPing,
            PublicRefs = 5,
            Oxid = 0x1122334455667788,
            Oid = 0x99aabbccddeeff00,
            Ipid = Guid.Parse("11223344-5566-7788-99aa-bbccddeeff00"),
        };

        var w = new ByteWriter(ByteOrder.Little);
        std.PackInto(w);
        byte[] bytes = w.ToArray();
        Assert.Equal(40, bytes.Length); // 4+4+8+8+16

        StdObjRef back = StdObjRef.Parse(new ByteReader(bytes, ByteOrder.Little));
        Assert.Equal(std.Flags, back.Flags);
        Assert.Equal(std.PublicRefs, back.PublicRefs);
        Assert.Equal(std.Oxid, back.Oxid);
        Assert.Equal(std.Oid, back.Oid);
        Assert.Equal(std.Ipid, back.Ipid);
    }

    [Fact]
    public void ObjRef_Standard_RoundTripsAndKeepsTheMeowSignature()
    {
        var objRef = new ObjRef
        {
            Flags = DcomConstants.FlagsObjRefStandard,
            Iid = DcomConstants.IID_IRemUnknown,
            Std = new StdObjRef
            {
                Flags = 0,
                PublicRefs = 1,
                Oxid = 0xdeadbeefcafef00d,
                Oid = 0x0102030405060708,
                Ipid = Guid.Parse("00000143-1234-5678-9abc-def012345678"),
            },
            Resolver = new DualStringArray
            {
                StringBindings = new[] { new StringBinding(7, "VM[49668]") },
                SecurityBindings = new[] { new SecurityBinding(9, 0xffff, "HOST") },
            },
        };

        byte[] bytes = objRef.Pack();
        // Signature "MEOW" in little-endian is the first four bytes.
        Assert.Equal((byte)'M', bytes[0]);
        Assert.Equal((byte)'E', bytes[1]);
        Assert.Equal((byte)'O', bytes[2]);
        Assert.Equal((byte)'W', bytes[3]);

        ObjRef back = ObjRef.Parse(new ByteReader(bytes, ByteOrder.Little));
        Assert.Equal(DcomConstants.FlagsObjRefStandard, back.Flags);
        Assert.Equal(DcomConstants.IID_IRemUnknown, back.Iid);
        Assert.NotNull(back.Std);
        Assert.Equal(objRef.Std.Oxid, back.Std!.Oxid);
        Assert.Equal(objRef.Std.Ipid, back.Ipid);
        Assert.NotNull(back.Resolver);
        Assert.Equal("VM[49668]", back.Resolver!.StringBindings[0].NetworkAddr);
    }

    [Fact]
    public void ObjRef_Custom_PreservesClsidAndObjectData()
    {
        var objRef = new ObjRef
        {
            Flags = DcomConstants.FlagsObjRefCustom,
            Iid = DcomConstants.IID_IUnknown,
            Clsid = DcomConstants.CLSID_ActivationPropertiesOut,
            CustomCbExtension = 0,
            CustomObjectData = new byte[] { 0x01, 0x02, 0x03, 0x04, 0xCC, 0xCC },
        };

        ObjRef back = ObjRef.Parse(new ByteReader(objRef.Pack(), ByteOrder.Little));
        Assert.Equal(DcomConstants.FlagsObjRefCustom, back.Flags);
        Assert.Equal(DcomConstants.CLSID_ActivationPropertiesOut, back.Clsid);
        Assert.Equal(objRef.CustomObjectData, back.CustomObjectData);
    }

    [Fact]
    public void MInterfacePointer_WrapsAndUnwrapsTheObjRef()
    {
        var objRef = new ObjRef
        {
            Flags = DcomConstants.FlagsObjRefStandard,
            Iid = DcomConstants.IID_IRemUnknown2,
            Std = new StdObjRef { Oxid = 42, Oid = 7, Ipid = Guid.NewGuid() },
            Resolver = new DualStringArray(),
        };

        var mip = new MInterfacePointer { Data = objRef.Pack() };
        MInterfacePointer backPtr = MInterfacePointer.Parse(new ByteReader(mip.Pack(), ByteOrder.Little));
        Assert.Equal(objRef.Pack(), backPtr.Data);

        ObjRef unwrapped = backPtr.AsObjRef();
        Assert.Equal(DcomConstants.IID_IRemUnknown2, unwrapped.Iid);
        Assert.Equal((ulong)42, unwrapped.Std!.Oxid);
    }

    [Fact]
    public void ObjRef_Parse_RejectsABadSignature()
    {
        byte[] bad = new byte[32];
        Assert.Throws<InvalidDataException>(() =>
            ObjRef.Parse(new ByteReader(bad, ByteOrder.Little)));
    }

    [Fact]
    public void ComVersion_DefaultsToTheModernClient_5_7()
    {
        var v = new ComVersion();
        Assert.Equal(5, v.MajorVersion);
        Assert.Equal(7, v.MinorVersion);
        Assert.Equal("0500 0700".Replace(" ", string.Empty),
            Convert.ToHexString(v.Pack()).ToLowerInvariant());
    }

    [Fact]
    public void OrpcThis_Is32Bytes_WithNullExtensionsPointer_AndRoundTrips()
    {
        var cid = Guid.Parse("aabbccdd-eeff-0011-2233-445566778899");
        var o = new OrpcThis { Flags = 1, Cid = cid };
        byte[] bytes = o.Pack();

        Assert.Equal(32, bytes.Length); // COMVERSION(4) + flags(4) + reserved(4) + CID(16) + extptr(4)
        // The extensions pointer (last 4 bytes) is NULL — the realistic no-extensions value.
        Assert.Equal(new byte[] { 0, 0, 0, 0 }, bytes[^4..]);

        OrpcThis back = OrpcThis.Parse(new ByteReader(bytes, ByteOrder.Little));
        Assert.Equal((uint)1, back.Flags);
        Assert.Equal(cid, back.Cid);
        Assert.Equal(5, back.Version.MajorVersion);
        Assert.Equal(7, back.Version.MinorVersion);
    }

    [Fact]
    public void OrpcThat_Is8Bytes_WithNullExtensionsPointer_AndRoundTrips()
    {
        var o = new OrpcThat { Flags = 0 };
        byte[] bytes = o.Pack();
        Assert.Equal(8, bytes.Length);
        Assert.Equal(new byte[] { 0, 0, 0, 0 }, bytes[^4..]);

        OrpcThat back = OrpcThat.Parse(new ByteReader(bytes, ByteOrder.Little));
        Assert.Equal((uint)0, back.Flags);
    }
}
