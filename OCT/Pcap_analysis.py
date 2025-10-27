
from scapy.all import *
from ipaddress import ip_address
from scapy.utils import checksum
from datetime import datetime

# Protocol number mapping for IP layer
protocols = {
    1: 'ICMP',
    2: 'IGMP',
    6: 'TCP',
    17: 'UDP',
    47: 'GRE',
    89: 'OSPF',
    # Add more as needed
}


class PacketAnalyzer:
    @staticmethod
    def _get_ethertype_name(eth_type):
        eth_map = {
            0x0800: "IPv4 (0x0800)",
            0x0806: "ARP (0x0806)",
            0x86DD: "IPv6 (0x86DD)",
            0x8100: "VLAN-tagged frame (0x8100)",
            0x88CC: "LLDP (0x88CC)",
            0x8847: "MPLS (0x8847)"
        }
        return eth_map.get(eth_type, f"Unknown (0x{eth_type:04x})")

    def _data_link_layer(self, pkt):
        result = {}
        if Ether in pkt:
            ether = pkt[Ether]
            result['srcmac'] = ether.src
            result['dstmac'] = ether.dst
            result['ethertype'] = self._get_ethertype_name(ether.type)
            result['framelen'] = len(pkt)
            result['pkttime'] = str(datetime.fromtimestamp(int(pkt.time)))
            print("----- Frame -----")
            print("Source MAC: ", ether.src)
            print("Destination: ", ether.dst)
            print("Ether Type: ", self._get_ethertype_name(ether.type))
            print("Frame Length: ", len(pkt), "bytes")
            print("Packet Time: ", datetime.fromtimestamp(int(pkt.time)))
            def mac_type(mac):
                first_octet = int(mac.split(":")[0], 16)
                if mac.lower() == "ff:ff:ff:ff:ff:ff":
                    return "Broadcast"
                elif first_octet & 1:
                    return "Multicast"
                else:
                    return "Unicast"
            def mac_admin_type(mac):
                first_octet = int(mac.split(":")[0], 16)
                if (first_octet & 2):
                    return "Locally Administered"
                else:
                    return "Universally Administered"
            result['srcmactype'] = f"{mac_type(ether.src)} ({mac_admin_type(ether.src)})"
            result['dstmactype'] = f"{mac_type(ether.dst)} ({mac_admin_type(ether.dst)})"
            print(f"Source MAC Type: {mac_type(ether.src)} ({mac_admin_type(ether.src)})")
            print(f"Destination MAC Type: {mac_type(ether.dst)} ({mac_admin_type(ether.dst)})")
        if Dot1Q in pkt:
            dot1q = pkt[Dot1Q]
            result['vlan'] = {'id': dot1q.vlan, 'prio': dot1q.prio, 'type': self._get_ethertype_name(dot1q.type)}
            print("----- VLAN -----")
            print("VLAN ID: ", dot1q.vlan)
            print("Priority: ", dot1q.prio)
            print("Type: ", self._get_ethertype_name(dot1q.type))
        if ARP in pkt:
            arp = pkt[ARP]
            result['arp'] = {
                'srcmac': arp.hwsrc,
                'srcip': arp.psrc,
                'dstmac': arp.hwdst,
                'dstip': arp.pdst,
                'op': "req" if arp.op == 1 else "rep"
            }
            print("----- ARP -----")
            print("Sender MAC: ", arp.hwsrc)
            print("Sender IP: ", arp.psrc)
            print("Target MAC: ", arp.hwdst)
            print("Target IP: ", arp.pdst)
            print("Operation: ", "Request" if arp.op == 1 else "Reply")
        if PPP in pkt:
            ppp = pkt[PPP]
            result['ppp'] = {
                'addr': getattr(ppp, 'address', 'N/A'),
                'ctrl': getattr(ppp, 'control', 'N/A'),
                'proto': hex(ppp.proto) if hasattr(ppp, 'proto') else 'N/A'
            }
            print("----- PPP -----")
            print("Address: ", getattr(ppp, 'address', 'N/A'))
            print("Control: ", getattr(ppp, 'control', 'N/A'))
            print("Protocol: ", hex(ppp.proto) if hasattr(ppp, 'proto') else 'N/A')
        if HDLC in pkt:
            hdlc = pkt[HDLC]
            result['hdlc'] = {
                'addr': getattr(hdlc, 'address', 'N/A'),
                'ctrl': getattr(hdlc, 'control', 'N/A')
            }
            print("----- HDLC -----")
            print("Address: ", getattr(hdlc, 'address', 'N/A'))
            print("Control: ", getattr(hdlc, 'control', 'N/A'))
        if LLC in pkt:
            llc = pkt[LLC]
            result['llc'] = {
                'dsap': hex(llc.dsap) if hasattr(llc, 'dsap') else 'N/A',
                'ssap': hex(llc.ssap) if hasattr(llc, 'ssap') else 'N/A',
                'ctrl': hex(llc.ctrl) if hasattr(llc, 'ctrl') else 'N/A'
            }
            print("----- LLC -----")
            print("DSAP: ", hex(llc.dsap) if hasattr(llc, 'dsap') else 'N/A')
            print("SSAP: ", hex(llc.ssap) if hasattr(llc, 'ssap') else 'N/A')
            print("Control: ", hex(llc.ctrl) if hasattr(llc, 'ctrl') else 'N/A')
        if SNAP in pkt:
            snap = pkt[SNAP]
            result['snap'] = {
                'oui': getattr(snap, 'OUI', 'N/A'),
                'code': hex(snap.code) if hasattr(snap, 'code') else 'N/A'
            }
            print("----- SNAP -----")
            print("OUI: ", getattr(snap, 'OUI', 'N/A'))
            print("Code: ", hex(snap.code) if hasattr(snap, 'code') else 'N/A')
        return result

    def _network_layer(self, pkt):
        result = {}
        if IP in pkt:
            ip = pkt[IP]
            result['ipv4'] = {
                'srcip': ip.src,
                'dstip': ip.dst,
                'proto': protocols[ip.proto]+f"({ip.proto})" if ip.proto in protocols else ip.proto,
                'ttl': ip.ttl,
                'ihl': ip.ihl * 4,
                'len': ip.len,
                'paylen': ip.len - (ip.ihl * 4),
                'flags': str(ip.flags),
                'frag': ip.frag,
                'srciptype': 'priv' if ip_address(ip.src).is_private else 'pub',
                'dstiptype': 'priv' if ip_address(ip.dst).is_private else 'pub',
                'fragpkt': (ip.flags == 1 or ip.frag > 0)
            }
            print("----- IPv4 (Network Layer) -----")
            print("Source IP:", ip.src)
            print("Destination IP:", ip.dst)
            print("Protocol:", result['ipv4']['proto'])
            print("TTL:", ip.ttl)
            print("Header Length:", ip.ihl * 4, "bytes")
            print("Total Length:", ip.len, "bytes")
            print("Payload Length:", ip.len - (ip.ihl * 4), "bytes")
            print("Flags:", ip.flags)
            print("Fragment Offset:", ip.frag)
            print(f"Source IP Type: {'Private' if ip_address(ip.src).is_private else 'Public'}")
            print(f"Destination IP Type: {'Private' if ip_address(ip.dst).is_private else 'Public'}")
            print("Fragmented Packet:", "Yes" if ip.flags == 1 or ip.frag > 0 else "No")
            try:
                if hasattr(ip, 'chksum'):
                    orig_chksum = ip.chksum
                    ip_bytes = bytearray(bytes(ip)[:ip.ihl * 4])
                    ip_bytes[10:12] = b'\x00\x00'
                    calc_sum = checksum(ip_bytes)
                    result['ipv4']['chksum'] = {
                        'orig': f"0x{orig_chksum:04x}",
                        'calc': f"0x{calc_sum:04x}",
                        'valid': orig_chksum == calc_sum
                    }
                    print(f"Header Checksum: 0x{orig_chksum:04x} (Calculated: 0x{calc_sum:04x}) "
                          f"{'[OK]' if orig_chksum == calc_sum else '[INVALID]'}")
            except Exception as e:
                print(f"Header Checksum: Error calculating ({e})")
            if ip.options:
                result['ipv4']['opts'] = [str(opt) for opt in ip.options]
                print("IP Options:")
                for opt in ip.options:
                    print(f"  - {opt}")
                if any('route' in str(opt).lower() for opt in ip.options):
                    result['ipv4']['srcrtwrn'] = True
                    print("Warning: Source routing option present (potential security risk)")
            if ip.ttl <= 1:
                result['ipv4']['ttlwrn'] = 'ttl<=1'
                print("Warning: TTL is 1 or less (may be traceroute or expiring packet)")
            elif ip.ttl <= 5:
                result['ipv4']['ttllow'] = f'ttl={ip.ttl}'
                print(f"Notice: TTL is low ({ip.ttl}), packet may be near end of life")
            if ip.proto == 1 and ICMP in pkt:
                icmp = pkt[ICMP]
                result['icmp'] = {'type': icmp.type, 'code': icmp.code}
                print("----- ICMP -----")
                print(f"Type: {icmp.type}, Code: {icmp.code}")
                if hasattr(icmp, 'id'):
                    result['icmp']['id'] = icmp.id
                    print(f"Identifier: {icmp.id}")
                if hasattr(icmp, 'seq'):
                    result['icmp']['seq'] = icmp.seq
                    print(f"Sequence: {icmp.seq}")
            elif ip.proto == 2 and IGMP in pkt:
                igmp = pkt[IGMP]
                result['igmp'] = {'type': igmp.type, 'grpaddr': igmp.gaddr if hasattr(igmp, 'gaddr') else 'N/A'}
                print("----- IGMP -----")
                print(f"Type: {igmp.type}, Group Address: {igmp.gaddr if hasattr(igmp, 'gaddr') else 'N/A'}")
            elif ip.proto == 47 and GRE in pkt:
                gre = pkt[GRE]
                result['gre'] = {'ver': gre.version, 'proto': hex(gre.proto) if hasattr(gre, 'proto') else 'N/A'}
                print("----- GRE -----")
                print(f"GRE Version: {gre.version}, Protocol: {hex(gre.proto) if hasattr(gre, 'proto') else 'N/A'}")
            elif ip.proto == 89 and OSPF in pkt:
                ospf = pkt[OSPF]
                result['ospf'] = {'type': ospf.type, 'rid': ospf.routerid if hasattr(ospf, 'routerid') else 'N/A'}
                print("----- OSPF -----")
                print(f"OSPF Type: {ospf.type}, Router ID: {ospf.routerid if hasattr(ospf, 'routerid') else 'N/A'}")
        if IPv6 in pkt:
            ipv6 = pkt[IPv6]
            def ipv6_type(addr):
                if addr.startswith("fe80"):
                    return "Link-local"
                elif addr.startswith(("fc", "fd")):
                    return "Unique local"
                elif addr == "::1":
                    return "Loopback"
                elif addr == "::":
                    return "Unspecified"
                elif addr.startswith("ff"):
                    return "Multicast"
                else:
                    return "Global Unicast"
            result['ipv6'] = {
                'srcip': ipv6.src,
                'dstip': ipv6.dst,
                'nh': ipv6.nh,
                'hlim': ipv6.hlim,
                'tc': ipv6.tc,
                'fl': ipv6.fl,
                'plen': ipv6.plen,
                'hlen': 40,
                'srciptype': ipv6_type(ipv6.src),
                'dstiptype': ipv6_type(ipv6.dst)
            }
            print("----- IPv6 (Network Layer) -----")
            print("Source IP:", ipv6.src)
            print("Destination IP:", ipv6.dst)
            print("Next Header:", ipv6.nh)
            print("Hop Limit:", ipv6.hlim)
            print("Traffic Class:", ipv6.tc)
            print("Flow Label:", ipv6.fl)
            print("Payload Length:", ipv6.plen, "bytes")
            print("Header Length: 40 bytes (fixed)")
            print(f"Source IPv6 Type: {ipv6_type(ipv6.src)}")
            print(f"Destination IPv6 Type: {ipv6_type(ipv6.dst)}")
            if ipv6.hlim <= 1:
                result['ipv6']['hlimwrn'] = 'hlim<=1'
                print("Warning: Hop Limit is 1 or less (may be traceroute or expiring packet)")
            elif ipv6.hlim <= 5:
                result['ipv6']['hlimlow'] = f'hlim={ipv6.hlim}'
                print(f"Notice: Hop Limit is low ({ipv6.hlim}), packet may be near end of life")
            ext_headers = []
            nh = ipv6.nh
            if nh in [0, 43, 44, 60]:
                if nh == 0:
                    ext_headers.append('Hop-by-Hop Options')
                if nh == 43:
                    ext_headers.append('Routing')
                if nh == 44:
                    ext_headers.append('Fragment')
                if nh == 60:
                    ext_headers.append('Destination Options')
            if ext_headers:
                result['ipv6']['exthdrs'] = ext_headers
                print(f"IPv6 Extension Headers Present: {', '.join(ext_headers)}")
        return result

    def _layer4_transport(self, pkt):
        result = {}
        if TCP in pkt:
            tcp = pkt[TCP]
            result['tcp'] = {
                'sport': tcp.sport,
                'dport': tcp.dport,
                'seq': tcp.seq,
                'ack': tcp.ack,
                'doff': tcp.dataofs * 4,
                'flags': str(tcp.flags),
                'win': tcp.window,
                'chksum': f"0x{tcp.chksum:04x}",
                'urg': tcp.urgptr,
                'opts': [str(opt) for opt in tcp.options] if tcp.options else []
            }
            print("----- TCP -----")
            print(f"Source Port: {tcp.sport}")
            print(f"Destination Port: {tcp.dport}")
            print(f"Sequence Number: {tcp.seq}")
            print(f"Acknowledgment Number: {tcp.ack}")
            print(f"Data Offset: {tcp.dataofs * 4} bytes")
            print(f"Flags: {tcp.flags}")
            print(f"Window Size: {tcp.window}")
            print(f"Checksum: 0x{tcp.chksum:04x}")
            print(f"Urgent Pointer: {tcp.urgptr}")
            if tcp.options:
                print("TCP Options:")
                for opt in tcp.options:
                    print(f"  - {opt}")
            if tcp.flags & 0x02:
                result['tcp']['syn'] = True
                print("SYN flag set (connection initiation)")
            if tcp.flags & 0x01:
                result['tcp']['fin'] = True
                print("FIN flag set (connection termination)")
            if tcp.flags & 0x04:
                result['tcp']['rst'] = True
                print("RST flag set (connection reset)")
            if tcp.flags == 0:
                result['tcp']['nullscan'] = True
                print("Null scan detected (no flags set)")
            if tcp.flags & 0x29 == 0x29:
                result['tcp']['xmasscan'] = True
                print("XMAS scan detected (FIN, PSH, URG set)")
        elif UDP in pkt:
            udp = pkt[UDP]
            result['udp'] = {
                'sport': udp.sport,
                'dport': udp.dport,
                'len': udp.len,
                'chksum': f"0x{udp.chksum:04x}"
            }
            print("----- UDP -----")
            print(f"Source Port: {udp.sport}")
            print(f"Destination Port: {udp.dport}")
            print(f"Length: {udp.len}")
            print(f"Checksum: 0x{udp.chksum:04x}")
        elif SCTP in pkt:
            sctp = pkt[SCTP]
            result['sctp'] = {
                'sport': sctp.sport,
                'dport': sctp.dport,
                'tag': sctp.tag,
                'chksum': f"0x{sctp.cksum:04x}"
            }
            print("----- SCTP -----")
            print(f"Source Port: {sctp.sport}")
            print(f"Destination Port: {sctp.dport}")
            print(f"Verification Tag: {sctp.tag}")
            print(f"Checksum: 0x{sctp.cksum:04x}")
        else:
            result['none'] = 'no l4'
            print("No TCP/UDP/SCTP transport layer found in this packet.")
        return result

    def _layer5_session(self, pkt):
        result = {}
        if TCP in pkt:
            tcp = pkt[TCP]
            if tcp.dport in [139, 445] or tcp.sport in [139, 445]:
                result['type'] = 'netbios/smb'
                print("----- Session Layer: NetBIOS/SMB -----")
                if pkt.haslayer('NBSS'):
                    nbss = pkt['NBSS']
                    result['netbios'] = {'msgtype': nbss.type, 'len': nbss.length}
                    print(f"NetBIOS Session Message Type: {nbss.type}")
                    print(f"NetBIOS Session Length: {nbss.length}")
                else:
                    result['info'] = 'maybe netbios/smb'
                    print("Possible NetBIOS/SMB session traffic (port 139/445)")
            if tcp.dport == 135 or tcp.sport == 135:
                result['type'] = 'rpc'
                result['info'] = 'maybe dce/rpc'
                print("----- Session Layer: RPC -----")
                print("Possible DCE/RPC session traffic (port 135)")
        return result

    def _layer6_presentation(self, pkt):
        result = {}
        if TCP in pkt:
            tcp = pkt[TCP]
            if tcp.dport in [443, 465, 993, 995] or tcp.sport in [443, 465, 993, 995]:
                payload = bytes(tcp.payload)
                if payload and payload[0] == 0x16:
                    result['tls'] = True
                    result['port'] = f'{tcp.sport}->{tcp.dport}'
                    print("----- Presentation Layer: TLS/SSL Handshake Detected -----")
                    print(f"TLS/SSL likely on port {tcp.sport}->{tcp.dport}")
                else:
                    result['enc'] = True
                    result['port'] = f'{tcp.sport}->{tcp.dport}'
                    print("Encrypted traffic likely (TLS/SSL port)")
        if Raw in pkt:
            raw = pkt[Raw].load
            try:
                decoded = raw.decode('ascii')
                result['encd'] = 'ascii'
                print("Presentation Layer: ASCII payload detected")
            except UnicodeDecodeError:
                try:
                    decoded = raw.decode('utf-8')
                    result['encd'] = 'utf8'
                    print("Presentation Layer: UTF-8 payload detected")
                except UnicodeDecodeError:
                    result['encd'] = 'bin'
                    print("Presentation Layer: Non-ASCII/UTF-8 payload (possibly binary, compressed, or encrypted)")
        return result

    def _layer7_application(self, pkt):
        result = {}
        if pkt.haslayer('HTTP') or (TCP in pkt and (pkt[TCP].dport == 80 or pkt[TCP].sport == 80)):
            if Raw in pkt:
                try:
                    http_data = pkt[Raw].load.decode(errors='replace')
                    if http_data.startswith(('GET', 'POST', 'HEAD', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'CONNECT')):
                        result['http'] = {'req': http_data.split('\r\n')[0]}
                        print("----- Application Layer: HTTP Request -----")
                        print(http_data.split('\r\n')[0])
                        for line in http_data.split('\r\n'):
                            if line.lower().startswith('host:'):
                                result['http']['host'] = line
                                print(line)
                            if line.lower().startswith('user-agent:'):
                                result['http']['ua'] = line
                                print(line)
                    elif http_data.startswith('HTTP/'):
                        result['http'] = {'resp': http_data.split('\r\n')[0]}
                        print("----- Application Layer: HTTP Response -----")
                        print(http_data.split('\r\n')[0])
                except Exception:
                    pass
        if DNS in pkt:
            dns = pkt[DNS]
            if dns.qr == 0:
                result['dns'] = {'q': dns.qd.qname.decode() if hasattr(dns.qd, 'qname') else 'N/A'}
                print("----- Application Layer: DNS -----")
                print(f"DNS Query for: {dns.qd.qname.decode() if hasattr(dns.qd, 'qname') else 'N/A'}")
            else:
                result['dns'] = {'resp': dns.an.rdata if hasattr(dns, 'an') and hasattr(dns.an, 'rdata') else 'N/A'}
                print("----- Application Layer: DNS -----")
                print(f"DNS Response: {dns.an.rdata if hasattr(dns, 'an') and hasattr(dns.an, 'rdata') else 'N/A'}")
        if TCP in pkt and (pkt[TCP].dport == 25 or pkt[TCP].sport == 25):
            if Raw in pkt:
                try:
                    smtp_data = pkt[Raw].load.decode(errors='replace')
                    result['smtp'] = {'cmd': smtp_data.split('\r\n')[0]}
                    print("----- Application Layer: SMTP -----")
                    print(smtp_data.split('\r\n')[0])
                except Exception:
                    pass
        if TCP in pkt and (pkt[TCP].dport in [20, 21] or pkt[TCP].sport in [20, 21]):
            if Raw in pkt:
                try:
                    ftp_data = pkt[Raw].load.decode(errors='replace')
                    result['ftp'] = {'cmd': ftp_data.split('\r\n')[0]}
                    print("----- Application Layer: FTP -----")
                    print(ftp_data.split('\r\n')[0])
                except Exception:
                    pass
        if TCP in pkt and (pkt[TCP].dport == 22 or pkt[TCP].sport == 22):
            if Raw in pkt:
                try:
                    ssh_data = pkt[Raw].load.decode(errors='replace')
                    result['ssh'] = {'banner': ssh_data.split('\r\n')[0]}
                    print("----- Application Layer: SSH -----")
                    print(ssh_data.split('\r\n')[0])
                except Exception:
                    pass
        if TCP in pkt and (pkt[TCP].dport == 23 or pkt[TCP].sport == 23):
            if Raw in pkt:
                try:
                    telnet_data = pkt[Raw].load.decode(errors='replace')
                    result['telnet'] = {'banner': telnet_data.split('\r\n')[0]}
                    print("----- Application Layer: Telnet -----")
                    print(telnet_data.split('\r\n')[0])
                except Exception:
                    pass
        if DHCP in pkt:
            dhcp = pkt[DHCP]
            result['dhcp'] = {'opts': [opt for opt in dhcp.options if isinstance(opt, tuple)]}
            print("----- Application Layer: DHCP -----")
            for opt in dhcp.options:
                if isinstance(opt, tuple):
                    print(f"DHCP Option: {opt[0]} = {opt[1]}")
        if SNMP in pkt:
            snmp = pkt[SNMP]
            result['snmp'] = {
                'ver': snmp.version,
                'comm': snmp.community.decode() if hasattr(snmp, 'community') else 'N/A'
            }
            print("----- Application Layer: SNMP -----")
            print(f"SNMP Version: {snmp.version}")
            print(f"Community: {snmp.community.decode() if hasattr(snmp, 'community') else 'N/A'}")
        return result

    def analyze_packet(self, pkt):
        final_result = {}
        final_result['l2'] = self._data_link_layer(pkt)
        final_result['l3'] = self._network_layer(pkt)
        final_result['l4'] = self._layer4_transport(pkt)
        final_result['l5'] = self._layer5_session(pkt)
        final_result['l6'] = self._layer6_presentation(pkt)
        final_result['l7'] = self._layer7_application(pkt)
        return final_result


# Layer 2: Data Link Layer


# Layer 3: Network Layer



# obsidian,notion

# Layer 4: Transport Layer



# Layer 5: Session Layer
# The session layer manages sessions (connections) between applications. In practice, session protocols are rare and often embedded in application protocols.

# Layer 6: Presentation Layer
# The presentation layer handles encoding, encryption, and compression. Detectable features include TLS/SSL, ASCII/Unicode, and some media types.

# Layer 7: Application Layer
# The application layer includes protocols like HTTP, DNS, SMTP, FTP, SSH, Telnet, SNMP, DHCP, etc.
# Features: protocol detection, request/response parsing, command/URL extraction, user agent, host, etc.






# Example usage:
if __name__ == "__main__":
    pkt_list = rdpcap('wire1.pcap')
    pkt = pkt_list[9]
    analyzer = PacketAnalyzer()
    print(analyzer.analyze_packet(pkt))



# Rules based on CIS
