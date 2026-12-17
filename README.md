# Behavioral Detection of Covert SSH Tunneling and Dynamic Port Forwarding in Segmented Networks

A hybrid passive intrusion detection framework combining **Snort 3** wire-level inspection rules with a **Python/Scapy** transport-layer behavioral classifier to detect covert SSH local (`-L`), remote (`-R`), and dynamic SOCKS5 (`-D`) port forwarding without payload decryption.

---

## Overview

System administrators rely on Secure Shell (SSH) to administer hosts across segmented enterprise networks. However, the SSH Connection Layer (`RFC 4254`) natively supports TCP channel multiplexing (`direct-tcpip` and `forwarded-tcpip`), allowing insiders or compromised bastion hosts to tunnel arbitrary HTTP, API, or internal service traffic over TCP/22.

Because symmetric encryption (e.g., AES-GCM, ChaCha20-Poly1305) obscures inner channel payloads from Deep Packet Inspection (DPI), this repository implements and evaluates a **two-stage passive detection pipeline**:
1. **Stage 1 (Snort 3 Signature & Rate Inspection):** Flags non-standard SSH ports (`!22`), high-frequency SYN connection bursts, and sustained mid-sized wire-packet bursts (`120–600 B`).
2. **Stage 2 (Behavioral Flow Classification):** Extracts encryption-invariant flow telemetry—active payload size statistics, sub-10 ms burst ratios, inter-arrival time (IAT) distributions, and directional `C2S/S2C` byte asymmetry—to separate legitimate interactive shells and bulk `scp` transfers from covert tunnels.

---

## Repository Structure

```text
.
├── rules/
│   └── local.rules             # Custom Snort 3 rules (SID 1000001–1000003)
├── scripts/
│   ├── extract_features.py     # Scapy passive flow feature extractor (PCAP -> CSV)
│   └── classify_tunnels.py     # Behavioral threshold classifier & confusion matrix
├── data/
│   └── phase3_features.csv     # Extracted 18-feature dataset across S1–S4
├── results/
│   └── snort_alert.txt         # Deterministic Snort 3 offline replay alert log
├── paper/
│   └── main.tex                # IEEEtran conference manuscript LaTeX source
├── requirements.txt            # Python dependencies
├── .gitignore                  # Git ignore rules for PCAPs and build artifacts
└── README.md
```

---

## Virtualized Testbed Architecture

All experiments were conducted on an air-gapped VirtualBox Internal Network (`ssh-tunnel-lab`, `192.168.60.0/24`) isolated from external background traffic.

```text
+-----------------------+       Encrypted SSHv2 (TCP/22)       +-----------------------+
|      Client-Host      | ===================================> |     Server-Pivot      |
|     192.168.60.10     |                                      |     192.168.60.20     |
| OpenSSH, curl, :8000  |                  ||                  |   sshd, HTTP :8080    |
+-----------------------+                  || Promiscuous Tap  +-----------------------+
                                           \/ (Allow All)
                               +------------------------+
                               |       Sensor-IDS       |
                               |     192.168.60.30      |
                               | Snort 3 + Scapy Engine |
                               +------------------------+
```

### Node Specifications

| Node | IP Address | vCPU / RAM | OS & Software Stack | Role |
| :--- | :--- | :--- | :--- | :--- |
| **`Client-Host`** | `192.168.60.10` | 2 vCPU / 2 GB | Ubuntu 24.04 LTS, OpenSSH Client, `curl`, Python HTTP (`:8000`) | Initiates shell, `scp`, `-L`, `-R`, and `-D` sessions |
| **`Server-Pivot`** | `192.168.60.20` | 2 vCPU / 2 GB | Ubuntu 24.04 LTS, `sshd` (`TCP/22`), Loopback HTTP (`:8080`) | Bastion pivot and internal target host |
| **`Sensor-IDS`** | `192.168.60.30` | 2 vCPU / 4 GB | Ubuntu 24.04 LTS, `tcpdump`, Snort 3 (`LibDAQ 3`), Python 3, Scapy | Passive SPAN tap, rule replay, and flow analysis |

---

## Traffic Scenarios

Five labeled `.pcap` traces were captured on `Sensor-IDS` (`enp0s3`) across benign administrative baselines and covert tunneling modes. *(Raw `.pcap` files are intentionally excluded from this repository via `.gitignore` due to file size, such as the ~51 MB `baseline_scp.pcap` trace; derived flow metrics are committed in `data/phase3_features.csv`.)*

| ID | PCAP File | Ground Truth | Workload Description |
| :--- | :--- | :--- | :--- |
| **`S1`** | `baseline_shell.pcap` | Benign Baseline | Interactive SSH session executing `ls -la`, `ps aux`, `df -h`, `uname -a`, and `who` at human typing pace |
| **`S2`** | `baseline_scp.pcap` | Benign Baseline | Bulk `scp` transfer of a 50 MB uncompressible `/dev/urandom` binary file to `Server-Pivot` |
| **`S3a`** | `tunnel_local.pcap` | Covert Tunnel | Local port forward (`ssh -fN -L 9000:127.0.0.1:8080`) relaying 30 HTTP requests at 2 s intervals |
| **`S3b`** | `tunnel_remote.pcap` | Covert Tunnel | Remote reverse forward (`ssh -fN -R 9001:127.0.0.1:8000`) relaying 30 HTTP requests from `Server-Pivot` back to `Client-Host` |
| **`S4`** | `tunnel_socks.pcap` | Covert Tunnel | Dynamic SOCKS5 proxy (`ssh -fN -D 1080`) relaying 25 HTTP requests with randomized 1–5 s jitter intervals |

---

## Detection Pipeline

### Stage 1: Snort 3 Rules (`rules/local.rules`)
Snort 3 evaluates three custom rules during offline PCAP replay (`--daq-dir /usr/local/lib/daq`):
* **`SID 1000001` (`SSH-EVASION`):** Detects cleartext `SSH-2.0-` handshakes within the first 8 bytes on non-standard ports (`!22`).
* **`SID 1000002` (`SSH-ANOMALY`):** Flags rapid SSH TCP `SYN` connection bursts (`> 5` attempts in `60 s` per source IP).
* **`SID 1000003` (`SSH-TUNNEL-CANDIDATE`):** Monitors established `TCP/22` flows (`flow:established,no_stream`) for sustained mid-sized wire packets (`dsize:120<>600`) exceeding `30` packets per `60 s`. *(Using `no_stream` evaluates raw wire packets directly rather than randomized TCP stream reassembly buffers, ensuring 100% deterministic offline replay.)*

### Stage 2: Transport-Layer Feature Extraction & Classification
`scripts/extract_features.py` parses bidirectional `TCP/22` packets between `192.168.60.10` and `192.168.60.20` and computes 18 flow metrics in `data/phase3_features.csv`. `scripts/classify_tunnels.py` then classifies each flow using deterministic behavioral boundaries:
* **`Legitimate_SCP` (Benign):** `Payload_Mean_B > 1000` and `Burst_Ratio_lt10ms > 0.90`
* **`Covert_SSH_Tunnel` (Covert):** `80 <= Payload_Mean_B <= 1000` and (`Burst_Ratio_lt10ms >= 0.65` or `Payload_Std_B >= 200`)
* **`Legitimate_Shell` (Benign):** Flows below the active payload and burst thresholds

---

## Experimental Results

### 1. Extracted Flow-Level Behavioral Features (`data/phase3_features.csv`)

| Scenario | Packets | Duration (s) | Payload Bytes | Mean Pld. (B) | Std. Pld. (B) | Mean IAT (s) | Burst Ratio (`<10 ms`) | `C2S/S2C` Byte Ratio |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`S1` Interactive Shell** | 1,129 | 34.39 | 56,438 | 59.4 | 222.6 | 0.0305 | 58.4% | 0.5891 |
| **`S2` Bulk `scp`** | 3,338 | 1.37 | 52,613,418 | 24,369.3 | 18,853.5 | 0.0004 | 99.7% | 1082.1378 |
| **`S3a` Local Forward (`-L`)** | 380 | 180.72 | 29,146 | 101.9 | 169.9 | 0.4768 | 78.9% | 0.7886 |
| **`S3b` Remote Forward (`-R`)** | 446 | 173.86 | 52,340 | 179.2 | 291.7 | 0.3907 | 82.3% | 1.8837 |
| **`S4` Dynamic SOCKS5 (`-D`)** | 292 | 251.89 | 23,966 | 109.9 | 190.2 | 0.8656 | 78.4% | 0.7865 |

### 2. Snort 3 Signature Baseline vs. Hybrid Behavioral Classifier

| Scenario | Ground Truth | Snort 3 Alerts (`SID 1000003`) | Snort 3 Outcome | Behavioral Prediction | Hybrid Verdict |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **`S1` Interactive Shell** | Benign | 0 | True Negative (TN) | `Legitimate_Shell` | **Benign (TN)** |
| **`S2` Bulk `scp`** | Benign | 83 | False Positive (FP) | `Legitimate_SCP` | **Benign (TN)** |
| **`S3a` Local Forward (`-L`)** | Covert | 0 | False Negative (FN) | `Covert_SSH_Tunnel` | **Detected (TP)** |
| **`S3b` Remote Forward (`-R`)** | Covert | 0 | False Negative (FN) | `Covert_SSH_Tunnel` | **Detected (TP)** |
| **`S4` Dynamic SOCKS5 (`-D`)** | Covert | 0 | False Negative (FN) | `Covert_SSH_Tunnel` | **Detected (TP)** |
| **Aggregate Performance** | **5 Flows** | **83 Total** | **TPR: 0.0%, FPR: 50.0%** | **TP: 3, FP: 0, TN: 2, FN: 0** | **TPR: 100.0%, FPR: 0.0%** |

---

## Quickstart & Reproduction

### Prerequisites
* **Snort 3** compiled with `LibDAQ 3` and `pcap` module support (`/usr/local/bin/snort`, using your local `/usr/local/etc/snort/snort.lua` config — not bundled in this repo)
* **Python 3.10+** with `scapy`:
  ```bash
  pip install -r requirements.txt
  ```

### Running the Pipeline
1. **Run the behavioral flow classifier against the extracted dataset:**
   ```bash
   python3 scripts/classify_tunnels.py
   ```
2. **Extract transport-layer features from raw PCAPs (place `.pcap` files in `pcaps/` or pass directory path):**
   ```bash
   python3 scripts/extract_features.py /path/to/pcaps data/phase3_features.csv
   ```
3. **Replay PCAPs through Snort 3:**
   ```bash
   for f in /path/to/pcaps/*.pcap; do
     echo "=== $f ==="
     snort -c /usr/local/etc/snort/snort.lua --daq-dir /usr/local/lib/daq \
           -R rules/local.rules -r "$f" -A alert_fast -q
   done
   ```

---

## Limitations & Operational Hardening

* **Testbed Scope:** The 100.0% TPR and 0.0% FPR reflect structural separability across five controlled single-session captures; multi-user enterprise deployments should pair flow telemetry with supervised models trained on mixed workloads (e.g., X11 forwarding or interactive `tmux` sessions).
* **NIC Segmentation Offloading:** Paravirtualized NIC offloading in VirtualBox coalesced consecutive `scp` segments in `S2` (`24,369.3 B` mean payload). Disable TSO/GSO/GRO/LRO (`ethtool -K <iface> tso off gso off gro off lro off`) on production sensor tap interfaces to preserve physical MTU framing.
* **Preventative Controls:** Pair passive IDS monitoring with host hardening in `/etc/ssh/sshd_config` (`AllowTcpForwarding no`, `PermitTunnel no` on non-bastion hosts) and short-lived OpenSSH user certificates omitting `permit-port-forwarding`.
