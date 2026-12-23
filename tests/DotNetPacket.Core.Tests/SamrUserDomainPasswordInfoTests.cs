using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Offline parse check for samr SamrGetUserDomainPasswordInformation
/// (<see cref="Samr.ParseUserDomainPasswordInformation"/>). The stub is a real Samba DC reply captured
/// in the lab for the Administrator account. A correct decode proves the
/// USER_DOMAIN_PASSWORD_INFORMATION walk (USHORT MinPasswordLength, 2-byte realignment to the ULONG
/// PasswordProperties) + NTSTATUS. Also validated live against the lab.
/// </summary>
public class SamrUserDomainPasswordInfoTests
{
    [Fact]
    public void ParsesSambaAdministratorPolicy()
    {
        // MinPasswordLength=7, PasswordProperties=0, NTSTATUS=0.
        byte[] stub = Convert.FromHexString("070000000000000000000000");

        (ushort minLength, uint properties, uint status) = Samr.ParseUserDomainPasswordInformation(stub);

        Assert.Equal(0u, status);
        Assert.Equal((ushort)7, minLength);
        Assert.Equal(0u, properties);
    }

    [Fact]
    public void ParsesComplexityRequiredPolicy()
    {
        // MinPasswordLength=0x0e (14), PasswordProperties=0x01 (DOMAIN_PASSWORD_COMPLEX), NTSTATUS=0.
        byte[] stub = Convert.FromHexString("0e0000000100000000000000");

        (ushort minLength, uint properties, uint status) = Samr.ParseUserDomainPasswordInformation(stub);

        Assert.Equal(0u, status);
        Assert.Equal((ushort)14, minLength);
        Assert.Equal(0x1u, properties);
    }
}
