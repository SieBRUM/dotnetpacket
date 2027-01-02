using DotNetPacket.Protocols.Dcom;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// DCOM activation response parsing (MS-DCOM 2.2.22.2.8 ScmReplyInfoData + 2.2.22.2.9 PropsOutInfo).
/// The reference is a response OBJREF_CUSTOM synthesized with stock impacket structures (a WbemLevel1Login
/// activation reply: OXID 0x1122334455667788, a RemUnknown IPID, authn hint 6, server COMVERSION 5.7, and
/// one returned interface OBJREF_STANDARD). Asserts the parser lifts the scalar reply fields and the
/// activated interface's IID/IPID. (The binding-list parse is proven separately by
/// <see cref="DcomObjRefTests"/>'s DualStringArray round-trip; impacket's isolated getData() expands the
/// DUALSTRINGARRAY array per element, which is not the spec-correct wire form a server sends.)
/// Sample/lab values only.
/// </summary>
public class DcomActivationResponseTests
{
    private const string ResponseHex =
        "4d454f5704000000a301000000000000c0000000000000463903000000000000c00000000000004600000000b4010000a40100000000000001100800cccccccc60000000cccccccca4010000700000000000000002000000020000000000000000000000000000000000000012e50000d176000000000000020000003903000000000000c000000000000046b601000000000000c0000000000000460200000094000000a000000001100800cccccccc80000000cccccccc0100000002c30000c13c0000660500000100000018ad09f36ad8d011a07500c04fb688200100000000000000010000000000020044000000440000004d454f570100000018ad09f36ad8d011a07500c04fb688200000000005000000887766554433221100ffeeddccbbaa990000000011112222333344445555666600000000fafafafa01100800cccccccc90000000cccccccc00000000784400008877665544332211787d000043010000aaaabbbbccccddddeeeeffff06000000050007002e00000017000c0007000000560000004d0000005b00000034000000390000003600000036000000380000005d000000000000000000000009000000ff00ff00630000006900000066000000730000002f000000760000006d0000000000000000000000";

    [Fact]
    public void ParseResponse_LiftsTheScmReplyScalarsAndTheActivatedInterface()
    {
        byte[] response = Convert.FromHexString(ResponseHex);
        ActivationResult result = ActivationProperties.ParseResponse(response);

        Assert.Equal(0x1122334455667788UL, result.Oxid);
        Assert.Equal(Guid.Parse("00000143-aaaa-bbbb-cccc-ddddeeeeffff"), result.IpidRemUnknown);
        Assert.Equal(6u, result.AuthnHint);
        Assert.Equal(5, result.ServerVersion.MajorVersion);
        Assert.Equal(7, result.ServerVersion.MinorVersion);

        // The returned interface is WbemLevel1Login; its IPID is where ORPC calls go.
        Assert.Equal(DcomConstants.FlagsObjRefStandard, result.InterfaceObjRef.Flags);
        Assert.Equal(Guid.Parse("f309ad18-d86a-11d0-a075-00c04fb68820"), result.InterfaceObjRef.Iid);
        Assert.Equal(Guid.Parse("00000000-1111-2222-3333-444455556666"), result.InterfaceIpid);
        Assert.Equal(0x1122334455667788UL, result.InterfaceObjRef.Std!.Oxid);
    }
}
