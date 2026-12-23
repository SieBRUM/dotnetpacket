using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Offline parse check for MS-NRPC DsrGetDcNameEx (<see cref="Nrpc.ParseGetDcNameEx"/>). The response
/// stub is a real Samba DC reply captured in the lab, so a correct decode proves the
/// DOMAIN_CONTROLLER_INFOW walk: inline referent ids + address type + 16-byte GUID + flags, then the
/// six deferred conformant-varying strings in field order. Also validated live against the lab.
/// Faithful read-only recon; no wire divergence.
/// </summary>
public class NrpcDcLocatorTests
{
    [Fact]
    public void ParsesDomainControllerInfo()
    {
        byte[] stub = Convert.FromHexString(
            "04000200080002000c00020001000000909cd4fe9262d94ebd9807ff0f054ea21000020014000200fd130080180002001c0002000500000000000000050000005c005c0056004d00000000000c000000000000000c0000005c005c003100320037002e0030002e0030002e00310000000400000000000000040000004c004100420000000a000000000000000a0000006c00610062002e006c006f00630061006c000000180000000000000018000000440065006600610075006c0074002d00460069007200730074002d0053006900740065002d004e0061006d0065000000180000000000000018000000440065006600610075006c0074002d00460069007200730074002d0053006900740065002d004e0061006d006500000000000000");

        (DomainControllerInfo? info, uint status) = Nrpc.ParseGetDcNameEx(stub);

        Assert.Equal(0u, status);
        Assert.NotNull(info);
        Assert.Equal(@"\\VM", info!.DomainControllerName);
        Assert.Equal(@"\\127.0.0.1", info.DomainControllerAddress);
        Assert.Equal("LAB", info.DomainName);
        Assert.Equal("lab.local", info.DnsForestName);
        Assert.Equal("Default-First-Site-Name", info.DcSiteName);
        Assert.Equal("Default-First-Site-Name", info.ClientSiteName);
        Assert.Equal(0x800013FDu, info.Flags);
        Assert.Equal(16, info.DomainGuid.Length);
    }
}
