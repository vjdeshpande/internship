# import time
# import win32evtlog

# server = 'localhost'
# logtype = 'Microsoft-Windows-Windows Defender/Operational'
# hand = win32evtlog.OpenEventLog(server, logtype)

# def check_events():
#     flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
#     events = win32evtlog.ReadEventLog(hand, flags, 0)
#     for e in events:
#         if e.EventID in [5001, 5010, 5012, 5101,5007]:
#             # Execute your code
#             print("Defender disabled! Running Python code...")
#             # ... call your function here
# i=0
# while True:
#     i+=1
#     print(f"Check {i}: Checking for events...")
#     check_events()
#     time.sleep(10)  # check every 10 seconds


from scapy.all import *

def callback(pkt):
    if Ether in pkt and pkt[Ether].type == 0x8892:
        print("PROFINET RT Frame detected!")
        pkt.show()

sniff(iface="Ethernet0", prn=callback, filter="ether proto 0x8892", count=10)
