import os
import sys
import time
import json
import platform
import subprocess
import logging
from typing import Dict, Any, List, Tuple

import numpy as np
import pandas as pd

# ML imports
from tensorflow.keras.models import load_model
import joblib

import logging

logging.basicConfig(
    filename=r"c:\Users\mohan\OneDrive\Desktop\AI_NGFW\logs\firewall_integration.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

# Optional sniffing libs (install as needed)
# pip install pyshark scapy
try:
    import pyshark  # live capture via tshark
except Exception:
    pyshark = None

try:
    from scapy.all import sniff, IP, TCP, UDP
except Exception:
    sniff = None
    IP = TCP = UDP = None

# -----------------------------
# Config
# -----------------------------
BASE_DIR = "c:/Users/mohan/OneDrive/Desktop/AI_NGFW" if platform.system() == "Windows" else "/opt/ai_ngfw"
DATA_PATH = os.path.join(BASE_DIR, "data", "final_dataset.csv")  # used only if scaler not found
SCALER_PATH = os.path.join(BASE_DIR, "ml_models", "scaler.pkl")  # ensure you saved this on Day 4
CNN_PATH = os.path.join(BASE_DIR, "ml_models", "cnn_model.h5")
ISO_PATH = os.path.join(BASE_DIR, "ml_models", "isolation_forest_model.pkl")

LOG_PATH = os.path.join(BASE_DIR, "logs")
os.makedirs(LOG_PATH, exist_ok=True)
logging.basicConfig(
    filename=os.path.join(LOG_PATH, "firewall_integration.log"),
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

# Decision thresholds
CNN_BLOCK_THRESHOLD = 0.5  # sigmoid probability >= 0.5 => malicious
ISO_ANOMALY_FLAG = True    # if Isolation Forest flags anomaly, we log/flag even if CNN says benign

# Mode: "csv" (dry-run) or "live"
MODE = os.environ.get("NGFW_MODE", "csv")  # set NGFW_MODE=live for sniffing

# -----------------------------
# Utilities
# -----------------------------
def load_models() -> Tuple[Any, Any, Any]:
    """Load CNN, Isolation Forest, and scaler."""
    if not os.path.exists(CNN_PATH):
        raise FileNotFoundError(f"CNN model not found at {CNN_PATH}")
    if not os.path.exists(ISO_PATH):
        raise FileNotFoundError(f"Isolation Forest model not found at {ISO_PATH}")

    cnn = load_model(CNN_PATH)
    iso = joblib.load(ISO_PATH)

    if os.path.exists(SCALER_PATH):
        scaler = joblib.load(SCALER_PATH)
    else:
        # Fallback: fit scaler from dataset (not ideal for production; better to save Day 4 scaler)
        logging.warning("Scaler not found. Fitting MinMaxScaler from dataset (fallback).")
        from sklearn.preprocessing import MinMaxScaler
        df = pd.read_csv(DATA_PATH)
        X = df.drop("label", axis=1)
        scaler = MinMaxScaler().fit(X.values)
        joblib.dump(scaler, SCALER_PATH)
        logging.info("Fallback scaler fitted and saved.")

    logging.info("Models loaded: CNN, Isolation Forest, Scaler.")
    return cnn, iso, scaler


def os_is_windows() -> bool:
    return platform.system() == "Windows"


def apply_firewall_block(ip: str, port: int = None, protocol: str = "tcp") -> None:
    """Apply firewall rule to block a source IP (and optional port)."""
    if os_is_windows():
        # Windows: use PowerShell/Netsh to add a blocking rule
        rule_name = f"AI_NGFW_Block_{ip}_{port or 'any'}"
        if port:
            cmd = [
                "powershell", "-Command",
                f"New-NetFirewallRule -DisplayName '{rule_name}' -Direction Inbound "
                f"-Action Block -RemoteAddress {ip} -Protocol {protocol.upper()} -RemotePort {port}"
            ]
        else:
            cmd = [
                "powershell", "-Command",
                f"New-NetFirewallRule -DisplayName '{rule_name}' -Direction Inbound "
                f"-Action Block -RemoteAddress {ip}"
            ]
    else:
        # Linux: iptables
        if port:
            cmd = ["sudo", "iptables", "-A", "INPUT", "-s", ip, "-p", protocol, "--dport", str(port), "-j", "DROP"]
        else:
            cmd = ["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]

    try:
        subprocess.run(cmd, check=True)
        logging.info(f"Firewall block applied: ip={ip}, port={port}, protocol={protocol}")
    except Exception as e:
        logging.error(f"Failed to apply firewall rule: {e}")


def log_decision(flow: Dict[str, Any], cnn_prob: float, iso_flag: bool, action: str) -> None:
    """Log classification decision in both JSON and plain text."""
    entry = {
        "timestamp": time.time(),
        "src_ip": flow.get("src_ip"),
        "dst_ip": flow.get("dst_ip"),
        "src_port": flow.get("src_port"),
        "dst_port": flow.get("dst_port"),
        "protocol": flow.get("protocol"),
        "features": flow.get("features"),
        "cnn_prob_malicious": float(cnn_prob),
        "iso_anomaly": bool(iso_flag),
        "action": action,
    }
    # JSON log (full detail for ML debugging)
    logging.info(json.dumps(entry))
    # Plain text log (for dashboard backend)
    logging.info(f"{action} | src={flow.get('src_ip')}:{flow.get('src_port')} -> "
                 f"{flow.get('dst_ip')}:{flow.get('dst_port')} | cnn={cnn_prob:.3f} iso={iso_flag}")


# -----------------------------
# Feature extraction (minimal)
# -----------------------------
FEATURE_COLUMNS = [
    'src_port', 'dst_port', 'duration', 'packets_count', 'fwd_packets_count', 'bwd_packets_count',
    'total_payload_bytes', 'fwd_total_payload_bytes', 'bwd_total_payload_bytes', 'payload_bytes_max',
    'payload_bytes_min', 'payload_bytes_mean', 'payload_bytes_std', 'payload_bytes_variance',
    'fwd_payload_bytes_max', 'fwd_payload_bytes_min', 'fwd_payload_bytes_mean', 'fwd_payload_bytes_std',
    'fwd_payload_bytes_variance', 'bwd_payload_bytes_max', 'bwd_payload_bytes_min', 'bwd_payload_bytes_mean',
    'bwd_payload_bytes_std', 'bwd_payload_bytes_variance', 'total_header_bytes', 'max_header_bytes',
    'min_header_bytes', 'mean_header_bytes', 'std_header_bytes', 'fwd_total_header_bytes',
    'fwd_max_header_bytes', 'fwd_min_header_bytes', 'fwd_mean_header_bytes', 'fwd_std_header_bytes',
    'bwd_total_header_bytes', 'bwd_max_header_bytes', 'bwd_min_header_bytes', 'bwd_mean_header_bytes',
    'bwd_std_header_bytes', 'fwd_avg_segment_size', 'bwd_avg_segment_size', 'avg_segment_size',
    'fwd_init_win_bytes', 'bwd_init_win_bytes', 'active_min', 'active_max', 'active_mean', 'active_std',
    'idle_min', 'idle_max', 'idle_mean', 'idle_std', 'bytes_rate', 'fwd_bytes_rate', 'bwd_bytes_rate',
    'packets_rate', 'bwd_packets_rate', 'fwd_packets_rate', 'down_up_rate', 'avg_fwd_bytes_per_bulk',
    'avg_fwd_packets_per_bulk', 'avg_fwd_bulk_rate', 'avg_bwd_bytes_per_bulk', 'avg_bwd_packets_bulk_rate',
    'avg_bwd_bulk_rate', 'fwd_bulk_state_count', 'fwd_bulk_total_size', 'fwd_bulk_per_packet',
    'fwd_bulk_duration', 'bwd_bulk_state_count', 'bwd_bulk_total_size', 'bwd_bulk_per_packet',
    'bwd_bulk_duration', 'fin_flag_counts', 'psh_flag_counts', 'urg_flag_counts', 'ece_flag_counts',
    'syn_flag_counts', 'ack_flag_counts', 'cwr_flag_counts', 'rst_flag_counts', 'fwd_fin_flag_counts',
    'fwd_psh_flag_counts', 'fwd_urg_flag_counts', 'fwd_ece_flag_counts', 'fwd_syn_flag_counts',
    'fwd_ack_flag_counts', 'fwd_cwr_flag_counts', 'fwd_rst_flag_counts', 'bwd_fin_flag_counts',
    'bwd_psh_flag_counts', 'bwd_urg_flag_counts', 'bwd_ece_flag_counts', 'bwd_syn_flag_counts',
    'bwd_ack_flag_counts', 'bwd_cwr_flag_counts', 'bwd_rst_flag_counts', 'packets_IAT_mean',
    'packet_IAT_std', 'packet_IAT_max', 'packet_IAT_min', 'packet_IAT_total', 'fwd_packets_IAT_mean',
    'fwd_packets_IAT_std', 'fwd_packets_IAT_max', 'fwd_packets_IAT_min', 'fwd_packets_IAT_total',
    'bwd_packets_IAT_mean', 'bwd_packets_IAT_std', 'bwd_packets_IAT_max', 'bwd_packets_IAT_min',
    'bwd_packets_IAT_total', 'subflow_fwd_packets', 'subflow_bwd_packets', 'subflow_fwd_bytes',
    'subflow_bwd_bytes'
]

def extract_features_from_packet(pkt) -> Dict[str, Any]:
    """Extract minimal features from a packet (Scapy) — demo only."""
    try:
        src_ip = pkt[IP].src if IP in pkt else None
        dst_ip = pkt[IP].dst if IP in pkt else None
        protocol = "tcp" if TCP in pkt else ("udp" if UDP in pkt else "other")
        src_port = pkt[TCP].sport if TCP in pkt else (pkt[UDP].sport if UDP in pkt else 0)
        dst_port = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else 0)

        # Minimal single-packet features (for demo). In production, aggregate per flow.
        features = {
            "src_port": float(src_port),
            "dst_port": float(dst_port),
            "packet_len_mean": float(len(pkt)),
            "packet_len_std": 0.0,
            "iat_mean": 0.0,
            "iat_std": 0.0,
            "flow_duration": 0.0,
            "pkt_count": 1.0,
            "bytes_total": float(len(pkt)),
            "tcp_flags_syn": 1.0 if TCP in pkt and pkt[TCP].flags & 0x02 else 0.0,
            "tcp_flags_ack": 1.0 if TCP in pkt and pkt[TCP].flags & 0x10 else 0.0,
            "tcp_flags_fin": 1.0 if TCP in pkt and pkt[TCP].flags & 0x01 else 0.0,
            "tcp_flags_rst": 1.0 if TCP in pkt and pkt[TCP].flags & 0x04 else 0.0,
        }

        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "features": features,
        }
    except Exception as e:
        logging.error(f"Feature extraction error: {e}")
        return {}


def features_to_array(flow: Dict[str, Any], scaler) -> np.ndarray:
    """Order features to match training columns and scale."""
    x = np.array([flow["features"].get(col, 0.0) for col in FEATURE_COLUMNS], dtype=np.float32)
    x_scaled = scaler.transform([x])[0]  # shape (len(FEATURE_COLUMNS),)
    # CNN expects (features, 1)
    return x_scaled.reshape(len(FEATURE_COLUMNS), 1)


# -----------------------------
# Decision engine
# -----------------------------
def classify_flow(cnn, iso, scaler, flow: Dict[str, Any]) -> Tuple[float, bool, str]:
    """Return (cnn_prob, iso_flag, action)."""
    x_cnn = features_to_array(flow, scaler)  # shape (F, 1)
    x_iso = np.array([flow["features"].get(col, 0.0) for col in FEATURE_COLUMNS], dtype=np.float32).reshape(1, -1)

    # CNN probability of malicious
    cnn_prob = float(cnn.predict(x_cnn[np.newaxis, ...], verbose=0)[0][0])

    # Isolation Forest: 1=normal, -1=anomaly
    iso_pred = int(iso.predict(x_iso)[0])
    iso_flag = (iso_pred == -1)

    # Decision logic
    if cnn_prob >= CNN_BLOCK_THRESHOLD:
        action = "BLOCK"
    elif ISO_ANOMALY_FLAG and iso_flag:
        action = "FLAG"
    else:
        action = "ALLOW"

    return cnn_prob, iso_flag, action


# -----------------------------
# CSV dry-run mode
# -----------------------------
def run_csv_mode(cnn, iso, scaler, csv_path: str) -> None:
    """Validate pipeline on a small CSV with the same feature columns."""
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"CSV not found: {csv_path}")

    df = pd.read_csv(csv_path)
    # Expect columns: FEATURE_COLUMNS + optional src_ip, dst_ip, protocol
    total, blocked, flagged, allowed = 0, 0, 0, 0

    for _, row in df.iterrows():
        flow = {
            "src_ip": row.get("src_ip", "0.0.0.0"),
            "dst_ip": row.get("dst_ip", "0.0.0.0"),
            "src_port": int(row.get("src_port", 0)),
            "dst_port": int(row.get("dst_port", 0)),
            "protocol": row.get("protocol", "tcp"),
            "features": {col: float(row.get(col, 0.0)) for col in FEATURE_COLUMNS},
        }
        cnn_prob, iso_flag, action = classify_flow(cnn, iso, scaler, flow)
        log_decision(flow, cnn_prob, iso_flag, action)

        total += 1
        if action == "BLOCK":
            blocked += 1
        elif action == "FLAG":
            flagged += 1
        else:
            allowed += 1

    print(f"\nCSV dry-run summary:")
    print(f"Total: {total} | BLOCK: {blocked} | FLAG: {flagged} | ALLOW: {allowed}")
    logging.info(f"CSV summary: total={total}, block={blocked}, flag={flagged}, allow={allowed}")


# -----------------------------
# Live sniff mode (Scapy)
# -----------------------------
def handle_packet(pkt, cnn, iso, scaler):
    flow = extract_features_from_packet(pkt)
    if not flow or not flow.get("features"):
        return
    cnn_prob, iso_flag, action = classify_flow(cnn, iso, scaler, flow)
    log_decision(flow, cnn_prob, iso_flag, action)

    if action == "BLOCK" and flow.get("src_ip"):
        apply_firewall_block(flow["src_ip"], flow.get("src_port"), flow.get("protocol"))

    # Optional: print concise console line
    print(f"{action} | src={flow.get('src_ip')}:{flow.get('src_port')} -> "
          f"{flow.get('dst_ip')}:{flow.get('dst_port')} | cnn={cnn_prob:.3f} iso={iso_flag}")


def run_live_mode(cnn, iso, scaler, iface: str = None):
    if sniff is None:
        raise RuntimeError("Scapy not available. Install with: pip install scapy")
    print("Starting live sniff... (Ctrl+C to stop)")
    sniff(prn=lambda p: handle_packet(p, cnn, iso, scaler), store=False, iface=iface)


# -----------------------------
# Main
# -----------------------------
def main():
    cnn, iso, scaler = load_models()

    if MODE == "csv":
        # Provide a small validation CSV with FEATURE_COLUMNS
        test_csv = os.path.join(BASE_DIR, "data", "day7_sample_flows.csv")
        print(f"Running CSV dry-run on: {test_csv}")
        run_csv_mode(cnn, iso, scaler, test_csv)
    elif MODE == "live":
        # For Windows, ensure Npcap is installed; for Linux, run with sudo
        iface = os.environ.get("NGFW_IFACE")  # e.g., "Ethernet" on Windows or "eth0" on Linux
        run_live_mode(cnn, iso, scaler, iface)
    else:
        print("Invalid MODE. Set NGFW_MODE=csv or NGFW_MODE=live.")
        sys.exit(1)

if __name__ == "__main__":
    main()