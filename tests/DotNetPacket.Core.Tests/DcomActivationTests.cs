using DotNetPacket.Protocols.Dcom;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// DCOM activation-properties BLOB (MS-DCOM 2.2.22) known-answer test. The reference is the exact
/// <c>pActProperties</c> OBJREF_CUSTOM stock impacket
/// (<c>dcomrt.IRemoteSCMActivator.RemoteCreateInstance</c>) emits for activating CLSID_WbemLevel1Login
/// requesting IID_IWbemLevel1Login — captured from impacket v0.13.1 — with the five NDR referent-id
/// spans masked to zero. impacket emits those referent low-words from uninitialized memory
/// (non-deterministic across runs); this port emits clean sequential referent ids, so the test
/// asserts every other byte matches impacket exactly and that our referent ids are the clean values.
/// Sample lab/well-known GUIDs only.
/// </summary>
public class DcomActivationTests
{
    private static readonly Guid ClsidWbemLevel1Login = new("8bc3f05e-d86b-11d0-a075-00c04fb68820");
    private static readonly Guid IidIWbemLevel1Login = new("f309ad18-d86a-11d0-a075-00c04fb68820");

    // The four referent spans (4 bytes each) impacket leaves uninitialized, by offset in the blob:
    // CustomHeader.pclsid (108), CustomHeader.pSizes (112), InstantiationInfo.pIID (260),
    // ScmRequestInfo.remoteRequest (388), remoteRequest.pRequestedProtseqs (400).
    private static readonly int[] ReferentOffsets = { 108, 112, 260, 388, 400 };

    // impacket's OBJREF_CUSTOM bytes with the five referent spans zeroed.
    private const string SkeletonHex =
        "4d454f5704000000a201000000000000c0000000000000463803000000000000c000000000000046" +
        "000000007801000068010000000000000110080" + "0" +
        "cccccccc88000000cccccccc6801000098000000000000000200000004000000" +
        "00000000000000000000000000000000" + // classInfoClsid (NULL)
        "0000000000000000" +                 // pclsid + pSizes referents (masked)
        "00000000" +                         // pdwReserved (NULL)
        "04000000" +                         // pclsid MaxCount
        "ab01000000000000c000000000000046" + // CLSID_InstantiationInfo
        "a501000000000000c000000000000046" + // CLSID_ActivationContextInfo
        "a401000000000000c000000000000046" + // CLSID_ServerLocationInfo
        "aa01000000000000c000000000000046" + // CLSID_ScmRequestInfo
        "04000000" +                         // pSizes MaxCount
        "58000000280000002000000030000000" + // sizes: 0x58,0x28,0x20,0x30
        // InstantiationInfo (TS1 + body + 0xFA*4)
        "01100800cccccccc44000000cccccccc" +
        "5ef0c38b6bd8d011a07500c04fb68820" + // classId
        "000000000000000000000000" +         // classCtx/actvflags/fIsSurrogate
        "01000000" +                         // cIID
        "00000000" +                         // instFlag
        "00000000" +                         // pIID referent (masked)
        "00000000" +                         // thisSize (0 on the wire)
        "05000700" +                         // clientCOMVersion 5.7
        "01000000" +                         // pIID MaxCount
        "18ad09f36ad8d011a07500c04fb68820" + // IID
        "fafafafa" +                         // pad
        // ActivationContextInfo
        "01100800cccccccc18000000cccccccc" +
        "000000000000000000000000000000000000000000000000" +
        // LocationInfo (not padded)
        "01100800cccccccc10000000cccccccc" +
        "00000000000000000000000000000000" +
        // ScmRequestInfo (TS1 + body + 0xFA*6)
        "01100800cccccccc1a000000cccccccc" +
        "00000000" +                         // pdwReserved (NULL)
        "00000000" +                         // remoteRequest referent (masked)
        "00000000" +                         // ClientImpLevel
        "0100" +                             // cRequestedProtseqs
        "aaaa" +                             // NDR alignment pad
        "00000000" +                         // pRequestedProtseqs referent (masked)
        "01000000" +                         // MaxCount
        "0700" +                             // protseq 7
        "fafafafafafa";                      // pad

    [Fact]
    public void BuildCreateInstanceProperties_MatchesImpacketByteForByteExceptReferentIds()
    {
        byte[] actual = ActivationProperties.BuildCreateInstanceProperties(
            ClsidWbemLevel1Login, IidIWbemLevel1Login);

        byte[] expected = Convert.FromHexString(SkeletonHex);
        Assert.Equal(expected.Length, actual.Length); // 416 bytes

        // Our clean referent ids live at the masked offsets; mask them before comparing the rest.
        byte[] masked = (byte[])actual.Clone();
        foreach (int off in ReferentOffsets)
        {
            for (int i = 0; i < 4; i++)
            {
                masked[off + i] = 0;
            }
        }

        Assert.Equal(expected, masked);
    }

    [Fact]
    public void BuildCreateInstanceProperties_EmitsCleanSequentialReferentIds()
    {
        byte[] actual = ActivationProperties.BuildCreateInstanceProperties(
            ClsidWbemLevel1Login, IidIWbemLevel1Login);

        uint ReferentAt(int off) =>
            (uint)(actual[off] | (actual[off + 1] << 8) | (actual[off + 2] << 16) | (actual[off + 3] << 24));

        // CustomHeader pclsid / pSizes.
        Assert.Equal(ActivationProperties.FirstReferent, ReferentAt(108));
        Assert.Equal(ActivationProperties.FirstReferent + 4, ReferentAt(112));
        // InstantiationInfo pIID.
        Assert.Equal(ActivationProperties.FirstReferent, ReferentAt(260));
        // ScmRequestInfo remoteRequest / pRequestedProtseqs.
        Assert.Equal(ActivationProperties.FirstReferent, ReferentAt(388));
        Assert.Equal(ActivationProperties.FirstReferent + 4, ReferentAt(400));

        // None is zero (a zero referent would mean a NULL pointer and break activation).
        foreach (int off in ReferentOffsets)
        {
            Assert.NotEqual(0u, ReferentAt(off));
        }
    }

    // impacket RemoteCreateInstance(opnum 4) request stub for the WbemLevel1Login activation, with the
    // ORPCTHIS causality id zeroed and all six referent spans masked (pActProperties ptr + the blob's
    // five). ORPCthis(32) + pUnkOuter NULL(4) + pActProperties{ptr(4) + MaxCount(4) + ulCntData(4) + blob}.
    private const string RequestStubHex =
        "05000700010000000000000000000000000000000000000000000000000000000000000000000000" +
        "a0010000a0010000" + // MaxCount + ulCntData (0x1a0 = 416)
        "4d454f5704000000a201000000000000c0000000000000463803000000000000c000000000000046" +
        "000000007801000068010000000000000110080" + "0" +
        "cccccccc88000000cccccccc68010000980000000000000002000000040000000000000000000000000000000000000000000000000000000000000004000000ab01000000000000c000000000000046a501000000000000c000000000000046a401000000000000c000000000000046aa01000000000000c000000000000046040000005800000028000000200000003000000001100800cccccccc44000000cccccccc5ef0c38b6bd8d011a07500c04fb6882000000000000000000000000001000000000000000000000000000000050007000100000018ad09f36ad8d011a07500c04fb68820fafafafa01100800cccccccc18000000cccccccc00000000000000000000000000000000000000000000000001100800cccccccc10000000cccccccc0000000000000000000000000000000001100800cccccccc1a000000cccccccc0000000000000000000000000100aaaa00000000010000000700fafafafafafa";

    [Fact]
    public void BuildRemoteCreateInstanceRequest_MatchesImpacketStubExceptReferentIds()
    {
        // Zero causality id so the stub is deterministic.
        var orpc = new OrpcThis { Flags = 1, Cid = Guid.Empty };
        byte[] actual = DcomActivator.BuildRemoteCreateInstanceRequest(
            ClsidWbemLevel1Login, IidIWbemLevel1Login, orpc);

        byte[] expected = Convert.FromHexString(RequestStubHex);
        Assert.Equal(expected.Length, actual.Length); // 464 bytes

        // Mask the six referent spans (pActProperties ptr at 36; blob spans at +48).
        int[] spans = { 36, 108 + 48, 112 + 48, 260 + 48, 388 + 48, 400 + 48 };
        byte[] masked = (byte[])actual.Clone();
        foreach (int off in spans)
        {
            for (int i = 0; i < 4; i++)
            {
                masked[off + i] = 0;
            }
        }

        Assert.Equal(expected, masked);

        // The pActProperties pointer is a clean, non-NULL referent.
        Assert.Equal(DcomActivator.ActPropertiesReferent,
            (uint)(actual[36] | (actual[37] << 8) | (actual[38] << 16) | (actual[39] << 24)));
    }
}
