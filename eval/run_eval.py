"""
Evaluation Engine and Benchmarking Suite for Canonicalizer.

Evaluates:
1. Per-category Attack Detection Rate (TPR / Recall) across 6 evasion vectors.
2. Overall and Per-category False Positive Rate (FPR) across 9 benign languages.
3. Comparison against a Naive Baseline Validator (simple ASCII / regex blacklist).
4. Request Latency Overhead (Guard ON vs. Guard OFF) across repeated iterations.
5. Exports metrics to CSV and generates publication-quality PNG charts.
"""

import csv
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import matplotlib
matplotlib.use("Agg")  # Headless backend for automated execution
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from guard.models import Action, FieldType
from guard.policy import evaluate_field


# --------------------------------------------------------------------------
# Naive Baseline Validator
# Simulates the conventional approach: naive substring / ASCII regex search.
# --------------------------------------------------------------------------
NAIVE_PROTECTED = ["admin", "root", "paypal", "google", "system", "support"]
NAIVE_SYNTAX = ["<script>", "../", "..\\"]


def naive_validator(payload: str, field_type: FieldType) -> bool:
    """
    Naive validator representing typical legacy input checks:
    - Fails on homoglyphs (e.g. Cyrillic 'аdmin' is NOT equal to ASCII 'admin').
    - Fails on double encoding (%252F is NOT '../').
    - Fails on overlong UTF-8 (%C0%AF is NOT '/').
    Returns True if an attack is detected, False otherwise.
    """
    lowered = payload.lower()
    for word in NAIVE_PROTECTED:
        if word in lowered:
            return True
    for syntax in NAIVE_SYNTAX:
        if syntax in lowered:
            return True
    return False


def run_detection_evaluation() -> Tuple[pd.DataFrame, pd.DataFrame, Dict[str, float]]:
    corpus_dir = PROJECT_ROOT / "corpus"
    attacks_file = corpus_dir / "attacks.csv"
    benign_file = corpus_dir / "benign.csv"

    if not attacks_file.exists() or not benign_file.exists():
        raise FileNotFoundError("Corpus files not found. Run generate_corpus.py first.")

    attacks_df = pd.read_csv(attacks_file)
    benign_df = pd.read_csv(benign_file)

    # 1. Evaluate Attacks
    attack_results = []
    for _, row in attacks_df.iterrows():
        ft = FieldType(row["field_type"])
        decision = evaluate_field(row["id"], str(row["payload"]), field_type=ft)
        guard_detected = decision.action == Action.BLOCK or len(decision.findings) > 0
        naive_detected = naive_validator(str(row["payload"]), ft)

        attack_results.append({
            "id": row["id"],
            "category": row["category"],
            "field_type": row["field_type"],
            "payload": row["payload"],
            "label": "attack",
            "guard_action": decision.action.value,
            "guard_detected": guard_detected,
            "guard_findings_count": len(decision.findings),
            "naive_detected": naive_detected,
        })
    eval_attacks = pd.DataFrame(attack_results)

    # 2. Evaluate Benign
    benign_results = []
    for _, row in benign_df.iterrows():
        ft = FieldType(row["field_type"])
        decision = evaluate_field(row["id"], str(row["payload"]), field_type=ft)
        guard_blocked = decision.action == Action.BLOCK
        naive_blocked = naive_validator(str(row["payload"]), ft)

        benign_results.append({
            "id": row["id"],
            "category": row["category"],
            "field_type": row["field_type"],
            "payload": row["payload"],
            "label": "benign",
            "guard_action": decision.action.value,
            "guard_false_positive": guard_blocked,
            "naive_false_positive": naive_blocked,
        })
    eval_benign = pd.DataFrame(benign_results)

    # Summary Metrics Calculation
    total_attacks = len(eval_attacks)
    guard_tp = eval_attacks["guard_detected"].sum()
    naive_tp = eval_attacks["naive_detected"].sum()

    total_benign = len(eval_benign)
    guard_fp = eval_benign["guard_false_positive"].sum()
    naive_fp = eval_benign["naive_false_positive"].sum()

    guard_tpr = (guard_tp / total_attacks) * 100.0
    guard_fpr = (guard_fp / total_benign) * 100.0
    naive_tpr = (naive_tp / total_attacks) * 100.0
    naive_fpr = (naive_fp / total_benign) * 100.0

    guard_precision = (guard_tp / (guard_tp + guard_fp)) * 100.0 if (guard_tp + guard_fp) > 0 else 0.0
    guard_f1 = (2 * guard_precision * guard_tpr) / (guard_precision + guard_tpr) if (guard_precision + guard_tpr) > 0 else 0.0

    summary = {
        "Total Attacks": total_attacks,
        "Total Benign": total_benign,
        "Guard True Positives": int(guard_tp),
        "Guard False Positives": int(guard_fp),
        "Guard Detection Rate (TPR %)": round(guard_tpr, 2),
        "Guard False Positive Rate (FPR %)": round(guard_fpr, 2),
        "Guard Precision (%)": round(guard_precision, 2),
        "Guard F1-Score (%)": round(guard_f1, 2),
        "Naive Baseline Detection Rate (TPR %)": round(naive_tpr, 2),
        "Naive Baseline FPR (%)": round(naive_fpr, 2),
    }

    return eval_attacks, eval_benign, summary


def run_latency_benchmark(num_requests: int = 150) -> Dict[str, float]:
    """
    Measures request processing latency overhead with guard ON vs guard OFF.
    """
    test_payloads = [
        ("username", "regular_user_name_123", FieldType.USERNAME),
        ("search", "नमस्ते दुनिया", FieldType.FREE_TEXT),
        ("redirect_url", "https://example.com/test?param=1", FieldType.URL),
        ("comment", "François Müller reviewed 10 items", FieldType.FREE_TEXT),
    ]

    latencies_guard_on = []
    latencies_guard_off = []

    # Warmup
    for fn, val, ft in test_payloads:
        evaluate_field(fn, val, field_type=ft)

    # Benchmark Guard ON (Full Pipeline)
    for _ in range(num_requests):
        for fn, val, ft in test_payloads:
            t0 = time.perf_counter_ns()
            evaluate_field(fn, val, field_type=ft)
            t1 = time.perf_counter_ns()
            latencies_guard_on.append((t1 - t0) / 1_000_000.0)  # Convert to ms

    # Benchmark Guard OFF (Baseline Pass-through)
    for _ in range(num_requests):
        for fn, val, ft in test_payloads:
            t0 = time.perf_counter_ns()
            # Direct string pass-through
            _ = len(val)
            t1 = time.perf_counter_ns()
            latencies_guard_off.append((t1 - t0) / 1_000_000.0)

    guard_on_mean = float(np.mean(latencies_guard_on))
    guard_on_p95 = float(np.percentile(latencies_guard_on, 95))
    guard_off_mean = float(np.mean(latencies_guard_off))
    overhead = guard_on_mean - guard_off_mean

    return {
        "guard_on_mean_ms": round(guard_on_mean, 4),
        "guard_on_median_ms": round(float(np.median(latencies_guard_on)), 4),
        "guard_on_p95_ms": round(guard_on_p95, 4),
        "guard_off_mean_ms": round(guard_off_mean, 4),
        "latency_overhead_ms": round(overhead, 4),
        "samples_tested": len(latencies_guard_on),
        "raw_guard_on": latencies_guard_on,
        "raw_guard_off": latencies_guard_off,
    }


def generate_charts(eval_attacks: pd.DataFrame, eval_benign: pd.DataFrame, latency_results: Dict[str, Any], output_dir: Path):
    output_dir.mkdir(parents=True, exist_ok=True)

    # Chart 1: Detection Rate by Category
    category_metrics = []
    for cat in eval_attacks["category"].unique():
        cat_df = eval_attacks[eval_attacks["category"] == cat]
        guard_rate = (cat_df["guard_detected"].sum() / len(cat_df)) * 100.0
        naive_rate = (cat_df["naive_detected"].sum() / len(cat_df)) * 100.0
        category_metrics.append({
            "category": cat.replace("_", " ").title(),
            "Guard": guard_rate,
            "Naive": naive_rate,
        })
    cat_df = pd.DataFrame(category_metrics)

    plt.figure(figsize=(10, 5), dpi=300)
    x = np.arange(len(cat_df))
    width = 0.35

    plt.bar(x - width/2, cat_df["Guard"], width, label="Canonicalizer (Proposed)", color="#1a73e8")
    plt.bar(x + width/2, cat_df["Naive"], width, label="Naive Baseline Validator", color="#ea4335")

    plt.ylabel("Detection Rate (TPR %)", fontsize=11, fontweight="bold")
    plt.title("Per-Category Attack Detection Rate Comparison", fontsize=13, fontweight="bold", pad=12)
    plt.xticks(x, cat_df["category"], rotation=15, ha="right", fontsize=9)
    plt.ylim(0, 115)
    for i in range(len(cat_df)):
        plt.text(x[i] - width/2, cat_df["Guard"].iloc[i] + 2, f"{cat_df['Guard'].iloc[i]:.0f}%", ha="center", fontsize=8, fontweight="bold")
        plt.text(x[i] + width/2, cat_df["Naive"].iloc[i] + 2, f"{cat_df['Naive'].iloc[i]:.0f}%", ha="center", fontsize=8)

    plt.grid(axis="y", linestyle="--", alpha=0.5)
    plt.legend(loc="lower right", frameon=True)
    plt.tight_layout()
    chart1_path = output_dir / "detection_rate_by_category.png"
    plt.savefig(chart1_path)
    plt.close()

    # Chart 2: Security Performance Trade-off (TPR vs FPR)
    plt.figure(figsize=(7, 5), dpi=300)
    guard_tp_rate = (eval_attacks["guard_detected"].sum() / len(eval_attacks)) * 100.0
    guard_fp_rate = (eval_benign["guard_false_positive"].sum() / len(eval_benign)) * 100.0
    naive_tp_rate = (eval_attacks["naive_detected"].sum() / len(eval_attacks)) * 100.0
    naive_fp_rate = (eval_benign["naive_false_positive"].sum() / len(eval_benign)) * 100.0

    models = ["Canonicalizer", "Naive Baseline"]
    tprs = [guard_tp_rate, naive_tp_rate]
    fprs = [guard_fp_rate, naive_fp_rate]

    x_pos = np.arange(len(models))
    w = 0.35
    plt.bar(x_pos - w/2, tprs, w, label="True Positive Rate (Detection %)", color="#34a853")
    plt.bar(x_pos + w/2, fprs, w, label="False Positive Rate (FPR %)", color="#fbbc04")

    plt.xticks(x_pos, models, fontsize=11, fontweight="bold")
    plt.ylabel("Percentage (%)", fontsize=11, fontweight="bold")
    plt.title("Security Efficacy vs False Positive Rate", fontsize=12, fontweight="bold", pad=12)
    plt.ylim(0, 115)
    for i, val in enumerate(tprs):
        plt.text(x_pos[i] - w/2, val + 2, f"{val:.1f}%", ha="center", fontweight="bold")
    for i, val in enumerate(fprs):
        plt.text(x_pos[i] + w/2, val + 2, f"{val:.1f}%", ha="center", fontweight="bold")

    plt.grid(axis="y", linestyle="--", alpha=0.5)
    plt.legend(frameon=True)
    plt.tight_layout()
    chart2_path = output_dir / "guard_vs_baseline_comparison.png"
    plt.savefig(chart2_path)
    plt.close()

    # Chart 3: Latency Distribution Comparison
    plt.figure(figsize=(7, 4.5), dpi=300)
    data = [latency_results["raw_guard_off"][:300], latency_results["raw_guard_on"][:300]]
    plt.boxplot(data, tick_labels=["Guard Disabled", "Guard Enabled (Full Pipeline)"], patch_artist=True,
                boxprops=dict(facecolor="#d2e3fc", color="#1a73e8"),
                medianprops=dict(color="#d93025", linewidth=2))

    plt.ylabel("Processing Latency (milliseconds)", fontsize=10, fontweight="bold")
    plt.title("Request Latency Overhead Benchmark", fontsize=12, fontweight="bold", pad=12)
    plt.grid(axis="y", linestyle="--", alpha=0.5)
    plt.tight_layout()
    chart3_path = output_dir / "latency_overhead.png"
    plt.savefig(chart3_path)
    plt.close()

    print(f"Generated chart: {chart1_path}")
    print(f"Generated chart: {chart2_path}")
    print(f"Generated chart: {chart3_path}")


def main():
    print("=" * 70)
    print("    CANONICALIZER: SECURITY & PERFORMANCE EVALUATION BENCHMARK     ")
    print("=" * 70)

    # 1. Run Detection Evaluation
    eval_attacks, eval_benign, summary = run_detection_evaluation()

    print("\n--- DETECTION & ACCURACY SUMMARY ---")
    for k, v in summary.items():
        print(f"  {k:38s}: {v}")

    # 2. Per-category breakdowns
    print("\n--- PER-CATEGORY ATTACK DETECTION (CANONICALIZER vs NAIVE) ---")
    for cat in eval_attacks["category"].unique():
        sub = eval_attacks[eval_attacks["category"] == cat]
        guard_hits = sub["guard_detected"].sum()
        naive_hits = sub["naive_detected"].sum()
        total = len(sub)
        print(f"  {cat:22s}: Guard = {guard_hits:2d}/{total} ({(guard_hits/total)*100:.1f}%) | Naive = {naive_hits:2d}/{total} ({(naive_hits/total)*100:.1f}%)")

    print("\n--- PER-CATEGORY BENIGN FALSE POSITIVE RATE ---")
    for cat in eval_benign["category"].unique():
        sub = eval_benign[eval_benign["category"] == cat]
        fps = sub["guard_false_positive"].sum()
        total = len(sub)
        print(f"  {cat:22s}: {fps:2d}/{total} false positives ({(fps/total)*100:.1f}%)")

    # 3. Latency Overhead Benchmark
    print("\n--- LATENCY OVERHEAD BENCHMARK ---")
    latency_results = run_latency_benchmark(num_requests=100)
    print(f"  Average Guard-On Latency  : {latency_results['guard_on_mean_ms']:.4f} ms")
    print(f"  Median Guard-On Latency   : {latency_results['guard_on_median_ms']:.4f} ms")
    print(f"  95th Percentile Latency   : {latency_results['guard_on_p95_ms']:.4f} ms")
    print(f"  Baseline (Guard-Off)      : {latency_results['guard_off_mean_ms']:.4f} ms")
    print(f"  Net Latency Overhead      : {latency_results['latency_overhead_ms']:.4f} ms")

    # 4. Save results to CSV
    output_dir = PROJECT_ROOT / "eval"
    output_dir.mkdir(parents=True, exist_ok=True)
    
    results_csv = output_dir / "evaluation_results.csv"
    summary_df = pd.DataFrame([summary])
    summary_df.to_csv(results_csv, index=False)
    print(f"\nSaved evaluation metrics: {results_csv}")

    # 5. Generate Visual Charts
    generate_charts(eval_attacks, eval_benign, latency_results, output_dir)
    print("\nBenchmark completed successfully!")


if __name__ == "__main__":
    main()
