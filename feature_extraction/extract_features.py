import pyshark
import pandas as pd

cap = pyshark.FileCapture("packets.pcap")

features = []

for pkt in cap:
    try:
        feature = {
            "timestamp": float(pkt.sniff_timestamp),
            "src_ip": pkt.ip.src,
            "dest_ip": pkt.ip.dst,   
            "protocol": pkt.highest_layer,
            "length": int(pkt.length)
        }
        features.append(feature)  
    except AttributeError:
        # skip packets without IP layer
        continue

df = pd.DataFrame(features)

df.to_csv("/data/features.csv", index=False)
print("Feature extraction complete. Saved to features.csv")