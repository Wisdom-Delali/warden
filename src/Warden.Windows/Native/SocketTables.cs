using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using Warden.Core.Engine;
using Warden.Core.Models;

namespace Warden.Windows.Native;

/// <summary>
/// Reads the TCP/UDP owner tables (the same data netstat -ano shows) via iphlpapi.
/// Rows are parsed from raw bytes with explicit offsets instead of marshalled structs: one less
/// place for layout bugs, and no per-row allocation from the marshaller.
/// </summary>
public sealed class SocketTables : ISocketSource
{
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const int UDP_TABLE_OWNER_PID = 1;
    private const uint ERROR_INSUFFICIENT_BUFFER = 122;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    private static readonly string[] TcpStates =
    {
        "UNKNOWN", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1",
        "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB",
    };

    public IReadOnlyList<RawSocket> GetSockets()
    {
        var list = new List<RawSocket>(512);
        ParseTcp4(Fetch(GetExtendedTcpTable, AF_INET, TCP_TABLE_OWNER_PID_ALL), list);
        ParseTcp6(Fetch(GetExtendedTcpTable, AF_INET6, TCP_TABLE_OWNER_PID_ALL), list);
        ParseUdp4(Fetch(GetExtendedUdpTable, AF_INET, UDP_TABLE_OWNER_PID), list);
        ParseUdp6(Fetch(GetExtendedUdpTable, AF_INET6, UDP_TABLE_OWNER_PID), list);
        return list;
    }

    private delegate uint TableFn(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    private static byte[] Fetch(TableFn fn, int af, int tableClass)
    {
        int size = 0;
        fn(IntPtr.Zero, ref size, false, af, tableClass, 0);
        // The table can grow between the size query and the read: retry a few times.
        for (int attempt = 0; attempt < 4; attempt++)
        {
            size += 4096;
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                uint rc = fn(buffer, ref size, false, af, tableClass, 0);
                if (rc == 0)
                {
                    var bytes = new byte[size];
                    Marshal.Copy(buffer, bytes, 0, size);
                    return bytes;
                }
                if (rc != ERROR_INSUFFICIENT_BUFFER) return Array.Empty<byte>();
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        return Array.Empty<byte>();
    }

    private static int Count(byte[] b) => b.Length < 4 ? 0 : BinaryPrimitives.ReadInt32LittleEndian(b);
    private static int Port(byte[] b, int offset) => (b[offset] << 8) | b[offset + 1]; // network byte order in low word
    private static int Dword(byte[] b, int offset) => BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(offset));
    private static IPAddress V4(byte[] b, int offset) => new(b.AsSpan(offset, 4));
    private static IPAddress V6(byte[] b, int offset, int scopeOffset) =>
        new(b.AsSpan(offset, 16), (uint)Dword(b, scopeOffset));
    private static string State(int s) => s >= 0 && s < TcpStates.Length ? TcpStates[s] : "UNKNOWN";

    // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid (6 × DWORD)
    private static void ParseTcp4(byte[] b, List<RawSocket> list)
    {
        const int rowSize = 24;
        int n = Count(b);
        for (int i = 0, o = 4; i < n && o + rowSize <= b.Length; i++, o += rowSize)
        {
            var state = State(Dword(b, o));
            var remote = V4(b, o + 12);
            list.Add(new RawSocket(NetProtocol.Tcp, V4(b, o + 4), Port(b, o + 8),
                state == "LISTEN" ? null : remote, Port(b, o + 16), state, Dword(b, o + 20)));
        }
    }

    // MIB_TCP6ROW_OWNER_PID: localAddr[16], localScope, localPort, remoteAddr[16], remoteScope, remotePort, state, pid
    private static void ParseTcp6(byte[] b, List<RawSocket> list)
    {
        const int rowSize = 56;
        int n = Count(b);
        for (int i = 0, o = 4; i < n && o + rowSize <= b.Length; i++, o += rowSize)
        {
            var state = State(Dword(b, o + 48));
            list.Add(new RawSocket(NetProtocol.Tcp, V6(b, o, o + 16), Port(b, o + 20),
                state == "LISTEN" ? null : V6(b, o + 24, o + 40), Port(b, o + 44), state, Dword(b, o + 52)));
        }
    }

    // MIB_UDPROW_OWNER_PID: localAddr, localPort, pid
    private static void ParseUdp4(byte[] b, List<RawSocket> list)
    {
        const int rowSize = 12;
        int n = Count(b);
        for (int i = 0, o = 4; i < n && o + rowSize <= b.Length; i++, o += rowSize)
            list.Add(new RawSocket(NetProtocol.Udp, V4(b, o), Port(b, o + 4), null, 0, "LISTEN", Dword(b, o + 8)));
    }

    // MIB_UDP6ROW_OWNER_PID: localAddr[16], localScope, localPort, pid
    private static void ParseUdp6(byte[] b, List<RawSocket> list)
    {
        const int rowSize = 28;
        int n = Count(b);
        for (int i = 0, o = 4; i < n && o + rowSize <= b.Length; i++, o += rowSize)
            list.Add(new RawSocket(NetProtocol.Udp, V6(b, o, o + 16), Port(b, o + 20), null, 0, "LISTEN", Dword(b, o + 24)));
    }
}
