#!/usr/bin/env python3
import csv
import os
import statistics
import sys
from scapy.all import PcapReader, IP, TCP

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_PCAP_DIR = os.path.join(REPO_ROOT, "pcaps")
DEFAULT_OUTPUT_CSV = os.path.join(REPO_ROOT, "data", "phase3_features.csv")

PCAP_DIR = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_PCAP_DIR
OUTPUT_CSV = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_OUTPUT_CSV

CLIENT_IP = "192.168.60.10"
SERVER_IP = "192.168.60.20"

DATASETS = [
    ("S1_Interactive_Shell", "baseline_shell.pcap"),
    ("S2_SCP_Transfer",      "baseline_scp.pcap"),
    ("S3a_Local_Forward",    "tunnel_local.pcap"),
    ("S3b_Remote_Forward",   "tunnel_remote.pcap"),
    ("S4_SOCKS_Proxy",       "tunnel_socks.pcap"),
]


def safe_mean(vals):
    return round(statistics.mean(vals), 4) if vals else 0.0


def safe_stdev(vals):
    return round(statistics.stdev(vals), 4) if len(vals) > 1 else 0.0


def analyze_pcap(scenario_label, filename):
    filepath = os.path.join(PCAP_DIR, filename)
    if not os.path.exists(filepath):
        print(f"[!] Missing file: {filepath}")
        return None

    timestamps = []
    nonzero_payload_lens = []
    c2s_packets = 0
    s2c_packets = 0
    c2s_bytes = 0
    s2c_bytes = 0

    with PcapReader(filepath) as reader:
        for pkt in reader:
            if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                continue

            ip = pkt[IP]
            tcp = pkt[TCP]

            if not ({ip.src, ip.dst} == {CLIENT_IP, SERVER_IP} and (tcp.sport == 22 or tcp.dport == 22)):
                continue

            ts = float(pkt.time)
            ip_hdr_len = ip.ihl * 4
            tcp_hdr_len = tcp.dataofs * 4
            payload_len = max(0, int(ip.len) - ip_hdr_len - tcp_hdr_len)

            timestamps.append(ts)
            if payload_len > 0:
                nonzero_payload_lens.append(payload_len)

            if ip.src == CLIENT_IP:
                c2s_packets += 1
                c2s_bytes += payload_len
            else:
                s2c_packets += 1
                s2c_bytes += payload_len

    total_packets = len(timestamps)
    if total_packets < 2:
        print(f"[!] Insufficient SSH packets in {filename} ({total_packets} packets)")
        return None

    timestamps.sort()
    duration = max(0.0001, timestamps[-1] - timestamps[0])
    iats = [timestamps[i] - timestamps[i - 1] for i in range(1, total_packets)]

    burst_pkts = sum(1 for dt in iats if dt < 0.01)
    idle_gaps = sum(1 for dt in iats if dt > 1.0)
    burst_ratio = round(burst_pkts / len(iats), 4)

    total_bytes = c2s_bytes + s2c_bytes
    byte_ratio_c2s_s2c = round(c2s_bytes / s2c_bytes, 4) if s2c_bytes > 0 else float("inf")
    pkt_ratio_c2s_s2c = round(c2s_packets / s2c_packets, 4) if s2c_packets > 0 else float("inf")

    return {
        "Scenario": scenario_label,
        "File": filename,
        "Total_Packets": total_packets,
        "Duration_s": round(duration, 3),
        "Total_Payload_Bytes": total_bytes,
        "Throughput_Bps": round(total_bytes / duration, 2),
        "Payload_Mean_B": safe_mean(nonzero_payload_lens),
        "Payload_Std_B": safe_stdev(nonzero_payload_lens),
        "Payload_Min_B": min(nonzero_payload_lens) if nonzero_payload_lens else 0,
        "Payload_Max_B": max(nonzero_payload_lens) if nonzero_payload_lens else 0,
        "IAT_Mean_s": safe_mean(iats),
        "IAT_Std_s": safe_stdev(iats),
        "Burst_Ratio_lt10ms": burst_ratio,
        "Idle_Gaps_gt1s": idle_gaps,
        "C2S_Bytes": c2s_bytes,
        "S2C_Bytes": s2c_bytes,
        "Byte_Ratio_C2S_S2C": byte_ratio_c2s_s2c,
        "Pkt_Ratio_C2S_S2C": pkt_ratio_c2s_s2c,
    }


def main():
    results = []
    for label, fname in DATASETS:
        row = analyze_pcap(label, fname)
        if row:
            results.append(row)

    if not results:
        print("No valid PCAP data extracted.")
        return

    os.makedirs(os.path.dirname(os.path.abspath(OUTPUT_CSV)), exist_ok=True)
    fieldnames = list(results[0].keys())
    with open(OUTPUT_CSV, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)

    header = (
        f"{'Scenario':<22} | {'Pkts':>6} | {'Dur(s)':>7} | {'Bytes':>9} | "
        f"{'PldMean':>7} | {'PldStd':>7} | {'IATMean':>7} | {'Burst%':>6} | {'C2S/S2C_B':>9}"
    )
    print("\n" + "=" * len(header))
    print(header)
    print("=" * len(header))
    for r in results:
        print(
            f"{r['Scenario']:<22} | {r['Total_Packets']:>6} | {r['Duration_s']:>7.2f} | "
            f"{r['Total_Payload_Bytes']:>9} | {r['Payload_Mean_B']:>7.1f} | {r['Payload_Std_B']:>7.1f} | "
            f"{r['IAT_Mean_s']:>7.4f} | {r['Burst_Ratio_lt10ms']*100:>5.1f}% | {r['Byte_Ratio_C2S_S2C']:>9}"
        )
    print("=" * len(header))
    print(f"\n[+] Full feature dataset exported to: {OUTPUT_CSV}\n")


if __name__ == "__main__":
    main()
