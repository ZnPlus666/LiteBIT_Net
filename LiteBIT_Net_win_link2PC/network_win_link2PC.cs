// Copyright (c) 2026 LiteBIT_Net contributors
// SPDX-License-Identifier: GPL-3.0-only
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.NetworkInformation;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;
using System.Diagnostics;
using System.Security.Cryptography;
using Microsoft.Win32;

public static class SrunMachineNetwork
{
    public sealed class Adapter
    {
        public string Id, Name, Kind, Address, Mask, Gateway;
        public int Index;
        public string[] DnsServers;
    }
    public sealed class Page
    {
        public int Status;
        public string Location, Body;
    }
    public static Adapter[] GetAdapters()
    {
        List<Adapter> result = new List<Adapter>();
        foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up ||
                (nic.NetworkInterfaceType != NetworkInterfaceType.Ethernet &&
                 nic.NetworkInterfaceType != NetworkInterfaceType.Wireless80211)) continue;
            if (Regex.IsMatch(nic.Description, "virtual|tunnel|miniport|vpn|wireguard|hyper-v|vmware|virtualbox|\\btap\\b|\\btun\\b",
                              RegexOptions.IgnoreCase)) continue;
            try
            {
                IPInterfaceProperties props = nic.GetIPProperties();
                string gateway = null;
                foreach (GatewayIPAddressInformation item in props.GatewayAddresses)
                    if (item.Address.AddressFamily == AddressFamily.InterNetwork &&
                        !item.Address.Equals(IPAddress.Any)) { gateway = item.Address.ToString(); break; }
                if (gateway == null) continue;
                List<string> dns = new List<string>();
                foreach (IPAddress item in props.DnsAddresses)
                    if (UsableIPv4(item)) dns.Add(item.ToString());
                // TUN DNS hijacking may clear the current DNS list. DHCP retains the LAN resolver.
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\" + nic.Id))
                {
                    if (key != null)
                        foreach (string field in new string[] {"DhcpNameServer", "NameServer"})
                            foreach (string item in Regex.Split(Convert.ToString(key.GetValue(field)), @"[\s,;]+"))
                            {
                                IPAddress parsed;
                                if (IPAddress.TryParse(item, out parsed) && UsableIPv4(parsed) &&
                                    !dns.Contains(parsed.ToString())) dns.Add(parsed.ToString());
                            }
                }
                foreach (UnicastIPAddressInformation item in props.UnicastAddresses)
                {
                    if (!UsableIPv4(item.Address) || item.Address.GetAddressBytes()[0] == 169) continue;
                    result.Add(new Adapter { Id=nic.Id, Name=nic.Name,
                        Kind=nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 ? "Wi-Fi" : "Ethernet",
                        Address=item.Address.ToString(), Mask=item.IPv4Mask.ToString(), Gateway=gateway,
                        Index=props.GetIPv4Properties().Index, DnsServers=dns.ToArray() });
                    break;
                }
            }
            catch (NetworkInformationException) { }
            catch (System.Security.SecurityException) { }
        }
        result.Sort(delegate(Adapter a, Adapter b) {
            int order = String.CompareOrdinal(a.Kind, b.Kind);
            return order != 0 ? order : a.Index.CompareTo(b.Index);
        });
        return result.ToArray();
    }
    static bool UsableIPv4(IPAddress ip)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(ip)) return false;
        byte[] b=ip.GetAddressBytes();
        return b[0] != 0 && b[0] < 224 && !(b[0] == 198 && (b[1] == 18 || b[1] == 19));
    }
    public static string NetworkKey(string server, Adapter adapter)
    {
        byte[] address=IPAddress.Parse(adapter.Address).GetAddressBytes();
        byte[] mask=IPAddress.Parse(adapter.Mask).GetAddressBytes();
        for (int i=0;i<4;i++) address[i] &= mask[i];
        string text=new Uri(server).Authority+"|"+adapter.Id+"|"+new IPAddress(address)+"|"+adapter.Mask+"|"+adapter.Gateway;
        using (SHA256 hash=SHA256.Create())
            return BitConverter.ToString(hash.ComputeHash(Encoding.UTF8.GetBytes(text))).Replace("-","").ToLowerInvariant();
    }
    static int Remaining(Stopwatch timer, int timeout)
    {
        int value=timeout-(int)timer.ElapsedMilliseconds;
        if (value <= 0) throw new TimeoutException("Network operation timed out.");
        return value;
    }
    static Socket BoundSocket(Adapter adapter, SocketType type, ProtocolType protocol)
    {
        if (adapter == null || adapter.Index <= 0) throw new ArgumentException("Physical interface is required.");
        IPAddress source=IPAddress.Parse(adapter.Address);
        if (source.AddressFamily != AddressFamily.InterNetwork) throw new ArgumentException("IPv4 is required.");
        Socket socket=new Socket(AddressFamily.InterNetwork, type, protocol);
        try
        {
            // Windows IP_UNICAST_IF: the interface index is passed in network byte order.
            socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(adapter.Index));
            socket.Bind(new IPEndPoint(source,0));
            return socket;
        }
        catch { socket.Dispose(); throw; }
    }
    static void SkipName(byte[] packet, ref int position)
    {
        int count=0;
        while (position < packet.Length && ++count < 128)
        {
            int length=packet[position++];
            if (length == 0) return;
            if ((length & 192) == 192) { if (position >= packet.Length) break; position++; return; }
            if (length > 63 || position+length > packet.Length) break;
            position+=length;
        }
        throw new InvalidDataException("Invalid DNS response.");
    }
    static int U16(byte[] packet,int offset)
    {
        if (offset+2 > packet.Length) throw new InvalidDataException("Short DNS response.");
        return (packet[offset]<<8)|packet[offset+1];
    }
    static IPAddress[] Resolve(string host, Adapter adapter, Stopwatch timer, int timeout)
    {
        IPAddress literal;
        if (IPAddress.TryParse(host,out literal))
        {
            if (literal.AddressFamily != AddressFamily.InterNetwork) throw new NotSupportedException("IPv4 is required.");
            return new IPAddress[] { literal };
        }
        if (host.Length > 253 || !Regex.IsMatch(host, @"\A[a-zA-Z0-9.-]+\z"))
            throw new ArgumentException("Invalid DNS host.");
        List<byte> query=new List<byte>();
        byte[] id=new byte[2];
        using (RandomNumberGenerator random=RandomNumberGenerator.Create()) random.GetBytes(id);
        query.AddRange(new byte[] {id[0],id[1],1,0,0,1,0,0,0,0,0,0});
        foreach (string label in host.TrimEnd('.').Split('.'))
        {
            if (label.Length == 0 || label.Length > 63) throw new ArgumentException("Invalid DNS label.");
            query.Add((byte)label.Length); query.AddRange(Encoding.ASCII.GetBytes(label));
        }
        query.AddRange(new byte[] {0,0,1,0,1});
        foreach (string resolver in adapter.DnsServers ?? new string[0])
        {
            try
            {
                using (Socket dns=BoundSocket(adapter,SocketType.Dgram,ProtocolType.Udp))
                {
                    dns.ReceiveTimeout=Math.Min(800,Remaining(timer,timeout));
                    dns.SendTimeout=Math.Min(800,Remaining(timer,timeout));
                    dns.Connect(IPAddress.Parse(resolver),53);
                    dns.Send(query.ToArray());
                    byte[] buffer=new byte[4096];
                    int length=dns.Receive(buffer);
                    if (length < 12 || buffer[0] != id[0] || buffer[1] != id[1] ||
                        (buffer[2]&128) == 0 || (buffer[3]&15) != 0 || (buffer[2]&2) != 0) continue;
                    byte[] packet=new byte[length]; Array.Copy(buffer,packet,length);
                    int position=12, questions=U16(packet,4), answers=U16(packet,6);
                    if (questions != 1 || answers > 128) continue;
                    SkipName(packet,ref position); position+=4;
                    List<IPAddress> result=new List<IPAddress>();
                    for (int i=0;i<answers;i++)
                    {
                        SkipName(packet,ref position);
                        int type=U16(packet,position), cls=U16(packet,position+2), size=U16(packet,position+8);
                        position+=10;
                        if (position+size > packet.Length) throw new InvalidDataException("Short DNS answer.");
                        if (type == 1 && cls == 1 && size == 4)
                        {
                            byte[] bytes=new byte[4]; Array.Copy(packet,position,bytes,0,4);
                            IPAddress address=new IPAddress(bytes);
                            if (UsableIPv4(address)) result.Add(address);
                        }
                        position+=size;
                    }
                    if (result.Count > 0) return result.ToArray();
                }
            }
            catch (SocketException) { }
            catch (InvalidDataException) { }
        }
        // Do not fall back to the global resolver: it can return TUN Fake-IP addresses.
        throw new IOException("Physical-interface DNS resolution failed.");
    }
    static string ReadLine(Stream stream, Socket socket, Stopwatch timer, int timeout, int max)
    {
        List<byte> bytes=new List<byte>();
        while (bytes.Count <= max+1)
        {
            socket.ReceiveTimeout=Remaining(timer,timeout);
            int value=stream.ReadByte();
            if (value < 0) throw new EndOfStreamException();
            if (value == 10)
            {
                if (bytes.Count == 0 || bytes[bytes.Count-1] != 13) throw new InvalidDataException("Invalid HTTP line.");
                bytes.RemoveAt(bytes.Count-1);
                if (bytes.Count > max) throw new InvalidDataException("HTTP line too long.");
                return Encoding.ASCII.GetString(bytes.ToArray());
            }
            bytes.Add((byte)value);
        }
        throw new InvalidDataException("HTTP line too long.");
    }
    static void CopyExact(Stream stream,Socket socket,Stopwatch timer,int timeout,MemoryStream output,int length)
    {
        byte[] buffer=new byte[4096];
        while (length > 0)
        {
            socket.ReceiveTimeout=Remaining(timer,timeout);
            int count=stream.Read(buffer,0,Math.Min(length,buffer.Length));
            if (count <= 0) throw new EndOfStreamException();
            output.Write(buffer,0,count); length-=count;
        }
    }
    static Page ReadPage(Stream stream,Socket socket,Stopwatch timer,int timeout)
    {
        string first=ReadLine(stream,socket,timer,timeout,4096);
        Match match=Regex.Match(first,@"\AHTTP/1\.[01] ([0-9]{3})(?: .*)?\z");
        if (!match.Success) throw new InvalidDataException("Invalid HTTP status.");
        int status=Int32.Parse(match.Groups[1].Value), total=first.Length;
        Dictionary<string,string> headers=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        while (true)
        {
            string line=ReadLine(stream,socket,timer,timeout,8192);
            total+=line.Length+2;
            if (total > 16384) throw new InvalidDataException("HTTP headers too large.");
            if (line.Length == 0) break;
            int colon=line.IndexOf(':');
            if (colon <= 0) throw new InvalidDataException("Invalid HTTP header.");
            string name=line.Substring(0,colon), value=line.Substring(colon+1).Trim();
            if (!Regex.IsMatch(name,@"\A[a-zA-Z0-9-]+\z")) throw new InvalidDataException("Invalid HTTP header name.");
            if (headers.ContainsKey(name) && (name.Equals("Content-Length",StringComparison.OrdinalIgnoreCase) ||
                name.Equals("Transfer-Encoding",StringComparison.OrdinalIgnoreCase)))
                throw new InvalidDataException("Duplicate HTTP framing header.");
            headers[name]=value;
        }
        string location; headers.TryGetValue("Location",out location);
        if (status != 200) return new Page {Status=status,Location=location,Body=""};
        string encoding;
        if (headers.TryGetValue("Content-Encoding",out encoding) && encoding != "identity")
            throw new NotSupportedException("Compressed response is not supported.");
        using (MemoryStream body=new MemoryStream())
        {
            string transfer, contentLength;
            if (headers.TryGetValue("Transfer-Encoding",out transfer))
            {
                if (!transfer.Equals("chunked",StringComparison.OrdinalIgnoreCase) || headers.ContainsKey("Content-Length"))
                    throw new InvalidDataException("Unsupported HTTP framing.");
                for (int chunks=0;chunks<4096;chunks++)
                {
                    string sizeLine=ReadLine(stream,socket,timer,timeout,256).Split(';')[0];
                    int size;
                    if (!Int32.TryParse(sizeLine,System.Globalization.NumberStyles.HexNumber,
                        System.Globalization.CultureInfo.InvariantCulture,out size) || size < 0 ||
                        size > 65536-body.Length) throw new InvalidDataException("HTTP body too large.");
                    if (size == 0)
                    {
                        int trailers=0;
                        while (true)
                        {
                            string trailer=ReadLine(stream,socket,timer,timeout,4096);
                            trailers+=trailer.Length+2;
                            if (trailers > 8192) throw new InvalidDataException("HTTP trailers too large.");
                            if (trailer.Length == 0) break;
                        }
                        return new Page {Status=status,Location=location,Body=Encoding.UTF8.GetString(body.ToArray())};
                    }
                    CopyExact(stream,socket,timer,timeout,body,size);
                    if (ReadLine(stream,socket,timer,timeout,0).Length != 0) throw new InvalidDataException();
                }
                throw new InvalidDataException("Too many HTTP chunks.");
            }
            if (headers.TryGetValue("Content-Length",out contentLength))
            {
                int size;
                if (!Int32.TryParse(contentLength,out size) || size < 0 || size > 65536) throw new InvalidDataException("HTTP body too large.");
                CopyExact(stream,socket,timer,timeout,body,size);
            }
            else
            {
                byte[] buffer=new byte[4096];
                while (true)
                {
                    socket.ReceiveTimeout=Remaining(timer,timeout);
                    int count=stream.Read(buffer,0,buffer.Length);
                    if (count == 0) break;
                    if (body.Length+count > 65536) throw new InvalidDataException("HTTP body too large.");
                    body.Write(buffer,0,count);
                }
            }
            return new Page {Status=status,Location=location,Body=Encoding.UTF8.GetString(body.ToArray())};
        }
    }
    public static Page Get(string address,Adapter adapter,int timeout,string userAgent,string referer,bool ajax)
    {
        Uri uri=new Uri(address);
        if (uri.Scheme != "http" || uri.UserInfo.Length != 0 || timeout < 1 || timeout > 10000)
            throw new ArgumentException("Only bounded plain HTTP requests without URL credentials are supported.");
        foreach (string value in new string[] {userAgent,referer,uri.Authority,uri.PathAndQuery})
            if (value != null && (value.IndexOf('\r') >= 0 || value.IndexOf('\n') >= 0))
                throw new ArgumentException("Invalid HTTP request.");
        Stopwatch timer=Stopwatch.StartNew();
        IPAddress[] addresses=Resolve(uri.DnsSafeHost,adapter,timer,timeout);
        foreach (IPAddress target in addresses)
        {
            using (Socket socket=BoundSocket(adapter,SocketType.Stream,ProtocolType.Tcp))
            {
                IAsyncResult pending=socket.BeginConnect(new IPEndPoint(target,uri.Port),null,null);
                try
                {
                    if (!pending.AsyncWaitHandle.WaitOne(Remaining(timer,timeout))) throw new TimeoutException();
                    socket.EndConnect(pending);
                }
                finally { pending.AsyncWaitHandle.Close(); }
                using (NetworkStream stream=new NetworkStream(socket,false))
                {
                    string request="GET "+uri.PathAndQuery+" HTTP/1.1\r\nHost: "+uri.Authority+
                        "\r\nUser-Agent: "+userAgent+"\r\nAccept: */*\r\nAccept-Encoding: identity"+
                        "\r\nCache-Control: no-cache, no-store\r\nPragma: no-cache\r\nConnection: close\r\n";
                    if (!String.IsNullOrEmpty(referer)) request+="Referer: "+referer+"\r\n";
                    if (ajax) request+="X-Requested-With: XMLHttpRequest\r\n";
                    request+="\r\n";
                    byte[] bytes=Encoding.ASCII.GetBytes(request);
                    socket.SendTimeout=Remaining(timer,timeout);
                    stream.Write(bytes,0,bytes.Length);
                    return ReadPage(stream,socket,timer,timeout);
                }
            }
        }
        throw new IOException("No physical-interface address was reachable.");
    }
}

