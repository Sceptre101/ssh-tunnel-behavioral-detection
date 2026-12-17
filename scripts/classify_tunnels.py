#!/usr/bin/env python3
import csv
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CSV = os.path.join(REPO_ROOT, "data", "phase3_features.csv")
INPUT_CSV = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_CSV


def classify_flow(row):
    pld_mean = float(row["Payload_Mean_B"])
    pld_std = float(row["Payload_Std_B"])
    burst = float(row["Burst_Ratio_lt10ms"])

    if pld_mean > 1000 and burst > 0.90:
        return "Legitimate_SCP", False

    if (80 <= pld_mean <= 1000) and (burst >= 0.65 or pld_std >= 200):
        return "Covert_SSH_Tunnel", True

    return "Legitimate_Shell", False


def main():
    tp = fp = tn = fn = 0
    print(f"{'Scenario':<22} | {'Ground Truth':<12} | {'Predicted':<18} | {'Result'}")
    print("-" * 72)

    with open(INPUT_CSV, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            scenario = row["Scenario"]
            is_tunnel_actual = scenario.startswith(("S3", "S4"))
            pred_label, is_tunnel_pred = classify_flow(row)

            if is_tunnel_actual and is_tunnel_pred:
                tp += 1
                outcome = "TP"
            elif not is_tunnel_actual and is_tunnel_pred:
                fp += 1
                outcome = "FP"
            elif not is_tunnel_actual and not is_tunnel_pred:
                tn += 1
                outcome = "TN"
            else:
                fn += 1
                outcome = "FN"

            truth_str = "Tunnel" if is_tunnel_actual else "Baseline"
            print(f"{scenario:<22} | {truth_str:<12} | {pred_label:<18} | {outcome}")

    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    print("-" * 72)
    print(f"Confusion Matrix -> TP: {tp}, FP: {fp}, TN: {tn}, FN: {fn}")
    print(f"True Positive Rate (TPR):  {tpr * 100:.1f}%")
    print(f"False Positive Rate (FPR): {fpr * 100:.1f}%")


if __name__ == "__main__":
    main()
