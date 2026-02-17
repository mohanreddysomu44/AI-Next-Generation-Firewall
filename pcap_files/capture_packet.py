import pyshark

TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"

with pyshark.LiveCapture(
    interface=r"\Device\NPF_{7D7BD09D-B1DF-4988-AB91-26DCC444678A}",
    output_file="packets.pcap",
    tshark_path=TSHARK_PATH
) as capture:
    print("Capturing packets... (10 seconds)")
    capture.sniff(timeout=10)
    print(f"Saved {len(capture)} packets to packets.pcap")