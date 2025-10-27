from scapy.all import *
# pkt=sniff(iface='Wi-Fi',count=10)
# wrpcap('live_captured.pcap',pkt,append=True)


rdpkt=rdpcap('wire1.pcap')

# rdpkt.summary()

# ips = []

# for pkt in rdpkt:
#     if IP in pkt and pkt[IP].src=='192.168.1.117':
#         ips.append(pkt[IP].src)
#         # ips.append(pkt[IP].dst)

# print(len(ips))

# my_ip = conf.route.route('0.0.0.0')[1]
# print(my_ip)


# echo request
# pkt=IP(dst="8.8.8.8")/ICMP(type=8)
# reply=sr1(pkt,timeout=2)

# if (reply):
#     print("Reply received: ", reply)
# else:
#     print("Error occoured")


