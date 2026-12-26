using System;
using System.Linq;
using DotNetPacket.Protocols.Dcerpc;
using Xunit;

namespace DotNetPacket.Core.Tests;

/// <summary>
/// Known-answer tests for <see cref="Par"/>, the MS-PAR async-spooler <b>coercion</b> request
/// builders (RpcAsyncOpenPrinter + RemoteFindFirstPrinterChangeNotificationEx — the SpoolSample /
/// async-PrinterBug trigger).
///
/// The reference hex below was produced offline by stock impacket 0.13.1. impacket 0.13.1 ships the
/// Ex change-notification struct only in <c>rprn</c>, so that is the byte oracle for the trigger body
/// (<c>par.py</c> mirrors the same RPC_V2_NOTIFY_OPTIONS structures). impacket assigns heap-derived
/// RANDOM referent ids, so the snippet forces them to the repo's sequential NdrWriter values
/// (0x00020000, +4 each, in wire order) before <c>.getData()</c>:
///
/// <code>
/// from impacket.dcerpc.v5 import par, rprn
/// from impacket.dcerpc.v5.dtypes import NULL
/// NN = 0x00020000
///
/// r = par.RpcAsyncOpenPrinter()
/// r['pPrinterName'] = '\\\\TARGET\\x\x00'; r['pDatatype'] = NULL
/// r['pDevModeContainer']['pDevMode'] = NULL; r['AccessRequired'] = par.SERVER_READ
/// ci = par.SPLCLIENT_CONTAINER(); ci['Level'] = 1; ci['ClientInfo']['tag'] = 1
/// info = par.SPLCLIENT_INFO_1()
/// info['dwSize']=0; info['pMachineName']='\\\\LABHOST\x00'; info['pUserName']=NULL
/// info['dwBuildNum']=0; info['dwMajorVersion']=0; info['dwMinorVersion']=0; info['wProcessorArchitecture']=0
/// ci['ClientInfo']['pClientInfo1'] = info; r['pClientInfo'] = ci
/// r.fields['pPrinterName'].fields['ReferentID'] = NN                                   # 0x00020000
/// ci.fields['ClientInfo'].fields['pClientInfo1'].fields['ReferentID'] = NN+4           # 0x00020004
/// info.fields['pMachineName'].fields['ReferentID'] = NN+8                              # 0x00020008
/// print(r.opnum, r.getData().hex())   # 0 -> OpenPrinterRaw
///
/// f = rprn.RpcRemoteFindFirstPrinterChangeNotificationEx()
/// f['hPrinter'] = bytes(range(20)); f['fdwFlags'] = rprn.PRINTER_CHANGE_ADD_JOB; f['fdwOptions'] = 0
/// f['pszLocalMachine'] = '\\\\LABHOST\\x\x00'; f['dwPrinterLocal'] = 0; f['pOptions'] = NULL
/// f.fields['pszLocalMachine'].fields['ReferentID'] = NN                                # 0x00020000
/// print(f.opnum, f.getData().hex())   # 65 -> FfpcnRaw
/// </code>
///
/// DotNetPacket matches impacket byte-for-byte EXCEPT the one documented divergence shared by the
/// whole port: NDR alignment pad is zero-filled here, where impacket poisons it (0xAB / 0xBF in these
/// payloads). Each OpenPrinter test asserts the builder equals the zero-filled bytes and separately
/// that the zero-filled bytes differ from impacket's raw output only in those pad positions. The
/// FFPCN trigger body has no interior pad, so it is byte-identical to impacket.
/// </summary>
public class ParTests
{
    // impacket 0.13.1 raw getData(), referent ids forced to the repo's sequential values (see snippet).
    private const string OpenPrinterRaw =
        "000002000b000000000000000b0000005c005c005400410052004700450054005c0078000000" +
        "bfbf" +                 // impacket NDR pad after the pPrinterName WSTR (DotNetPacket zero-fills)
        "000000000000000000000000020002000100000001000000040002000000000008000200000000000000000000000000000000000000" +
        "abab" +                 // impacket NDR pad after SPLCLIENT_INFO_1 scalars (DotNetPacket zero-fills)
        "0a000000000000000a0000005c005c004c004100420048004f00530054000000";

    // FFPCN trigger body — no interior pad, so impacket raw == the DotNetPacket bytes.
    private const string FfpcnRaw =
        "000102030405060708090a0b0c0d0e0f10111213" + // hPrinter PRINTER_HANDLE (20)
        "00010000" +                                 // fdwFlags = PRINTER_CHANGE_ADD_JOB
        "00000000" +                                 // fdwOptions = 0
        "00000200" +                                 // pszLocalMachine referent 0x00020000
        "0c000000000000000c000000" +                 // WSTR max/off/actual = 12
        "5c005c004c004100420048004f00530054005c0078000000" + // "\\LABHOST\x\0"
        "00000000" +                                 // dwPrinterLocal = 0
        "00000000";                                  // pOptions (PRPC_V2_NOTIFY_OPTIONS) = NULL

    private static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    // Replace impacket's NDR heap-fill pad bytes with 0x00 to obtain the DotNetPacket-expected bytes.
    // Safe for these payloads: wide chars are 00-7f, counts are small, and no legit 0xab/0xbf byte
    // occurs, so the only 0xab/0xbf present are alignment pad.
    private static string ZeroFill(string impacketHex)
    {
        byte[] b = Convert.FromHexString(impacketHex);
        for (int i = 0; i < b.Length; i++)
        {
            if (b[i] == 0xab || b[i] == 0xbf)
            {
                b[i] = 0x00;
            }
        }

        return Hex(b);
    }

    private static byte[] LabHandle() => Enumerable.Range(0, 20).Select(i => (byte)i).ToArray();

    // --- RpcAsyncOpenPrinter (opnum 0) ---

    [Fact]
    public void AsyncOpenPrinter_MatchesImpacketExceptPad()
    {
        byte[] stub = Par.BuildAsyncOpenPrinterRequest("\\\\TARGET\\x", "\\\\LABHOST");
        Assert.Equal(ZeroFill(OpenPrinterRaw), Hex(stub));
        Assert.NotEqual(OpenPrinterRaw, Hex(stub)); // only the 0xbf/0xab NDR pad differs
    }

    [Fact]
    public void AsyncOpenPrinter_UsesCleanSequentialReferentIds()
    {
        byte[] stub = Par.BuildAsyncOpenPrinterRequest("\\\\TARGET\\x", "\\\\LABHOST");

        // pPrinterName referent at offset 0, pClientInfo1 at 64, pMachineName at 72 — 0x00020000/4/8.
        Assert.Equal(NdrWriter.NonNullReferent, BitConverter.ToUInt32(stub, 0));
        Assert.Equal(NdrWriter.NonNullReferent + 4, BitConverter.ToUInt32(stub, 64));
        Assert.Equal(NdrWriter.NonNullReferent + 8, BitConverter.ToUInt32(stub, 72));
    }

    [Fact]
    public void AsyncOpenPrinter_OpnumAndAccessDefaultMatchImpacket()
    {
        Assert.Equal(0, Par.OpnumRpcAsyncOpenPrinter);
        Assert.Equal(0x00020002u, Par.ServerRead); // SERVER_READ, the helper's default accessRequired
    }

    // --- RemoteFindFirstPrinterChangeNotificationEx (opnum 65) — the coercion trigger ---

    [Fact]
    public void Ffpcn_Trigger_IsByteIdenticalToImpacket()
    {
        byte[] stub = Par.BuildRemoteFindFirstPrinterChangeNotificationExRequest(
            LabHandle(), Par.PrinterChangeAddJob, "\\\\LABHOST\\x");

        // No interior NDR pad, so byte-identical to impacket (no zero-fill divergence).
        Assert.Equal(FfpcnRaw, Hex(stub));
        Assert.Equal(ZeroFill(FfpcnRaw), Hex(stub));
    }

    [Fact]
    public void Ffpcn_CallbackPathCarriesCleanReferent()
    {
        byte[] stub = Par.BuildRemoteFindFirstPrinterChangeNotificationExRequest(
            LabHandle(), Par.PrinterChangeAddJob, "\\\\LABHOST\\x");

        // pszLocalMachine referent sits after hPrinter(20) + fdwFlags(4) + fdwOptions(4) = offset 28.
        Assert.Equal(NdrWriter.NonNullReferent, BitConverter.ToUInt32(stub, 28));
        Assert.Equal(0x00000100u, Par.PrinterChangeAddJob);        // PRINTER_CHANGE_ADD_JOB
        Assert.Equal(65, Par.OpnumRemoteFindFirstPrinterChangeNotificationEx);
    }

    [Fact]
    public void Interface_MatchesMsPar()
    {
        Assert.Equal(new Guid("76f03f96-cdfd-44fc-a22c-64950a001209"), Par.Interface.Uuid);
        Assert.Equal(1, Par.Interface.VersionMajor);
        Assert.Equal(0, Par.Interface.VersionMinor);
    }
}
