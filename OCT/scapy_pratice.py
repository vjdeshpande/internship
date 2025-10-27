# from scapy.all import IP, TCP, Raw, RandShort, hexdump, raw,ICMP,send

# pkt = IP(dst="192.168.1.118", src="192.168.1.118") / ICMP()/'Hello World'

# send(pkt)

# pkt.show2()


# b=raw(pkt)
# print("Raw Length:", len(b))
# print("first 64 bytes(hex):\n",hexdump(b,dump=True),sep="")


# print("\nIP src:", pkt[IP].src)
# print("IP dst:", pkt[IP].dst)
# print("TCP sport:", pkt[TCP].sport)
# print("TCP dport:", pkt[TCP].dport)
# print("IP checksum (may be None before show2):", pkt[IP].chksum)
# print("TCP checksum (may be None before show2):", pkt[TCP].chksum)



# ###[ IP ]###
#   version   = 4
#   ihl       = 5
#   tos       = 0x0
#   len       = 77
#   id        = 1
#   flags     = 
#   frag      = 0
#   ttl       = 64
#   proto     = tcp
#   chksum    = 0xaea4
#   src       = 10.0.0.5
#   dst       = 192.0.2.1
#   \options   \
# ###[ TCP ]###
#      sport     = 57921
#      dport     = http
#      seq       = 0
#      ack       = 0
#      dataofs   = 5
#      reserved  = 0
#      flags     = S
#      window    = 8192
#      chksum    = 0x9880
#      urgptr    = 0
#      options   = []
# ###[ Raw ]###
#         load      = b'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n'

# Raw Length: 77
# first 64 bytes(hex):
# 0000  45 00 00 4D 00 01 00 00 40 06 AE A4 0A 00 00 05  E..M....@.......
# 0010  C0 00 02 01 58 DA 00 50 00 00 00 00 00 00 00 00  ....X..P........
# 0020  50 02 20 00 21 E8 00 00 47 45 54 20 2F 20 48 54  P. .!...GET / HT
# 0030  54 50 2F 31 2E 31 0D 0A 48 6F 73 74 3A 20 65 78  TP/1.1..Host: ex
# 0040  61 6D 70 6C 65 2E 63 6F 6D 0D 0A 0D 0A           ample.com....

# IP src: 10.0.0.5
# IP dst: 192.0.2.1
# TCP sport: 26548
# TCP dport: 80
# IP checksum (may be None before show2): None
# TCP checksum (may be None before show2): None






# from Pcap_analysis import PacketAnalyzer
# from scapy.all import rdpcap

# if __name__ == "__main__":
#     pkt_list = rdpcap('wire1.pcap')
#     pkt = pkt_list[9]
#     analyzer = PacketAnalyzer()
#     print(analyzer.analyze_packet(pkt))


from scapy.all import *
print(get_if_list())

show_interfaces()