#!/usr/bin/env python3
"""Demo the paper's GTAE-IDS system (no P1): real T_fixed graph, 4 detectors, vote.

Shows the pipeline the paper describes end to end on real CIC-IDS2017 data:
GTAE encoder -> four anomaly detectors -> tie vote. It prints a few labelled
flows with their scores and the ensemble decision.

    PYTHONPATH=. .venv/bin/python demo/run_paper_demo.py --samples 10
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np
import torch

from src.detectors import build_detectors, fit_detectors, predict_detectors
from src.embed import embed_graph, load_model
from src.graph_builder import load_graph


def run(n_samples: int = 10, p: int = 8, seed: int = 0) -> None:
    if n_samples < 2 or n_samples % 2:
        raise SystemExit("--samples must be an even number >= 2")
    device = torch.device("cpu")
    root = Path("data/graphs/T_fixed")
    test = load_graph(root / f"p{p}" / "test.npz")
    train2 = load_graph(root / f"p{p}" / "train2.npz")

    print("=" * 78)
    print("  GTAE-IDS PAPER SYSTEM DEMO: encoder + 4 detectors + vote")
    print("=" * 78)
    print(f"[*] p = {p}, seed = {seed}, samples = {n_samples}, device = cpu")
    print("[*] Loading real CIC-IDS2017 test graph and GTAE checkpoint...")
    model, checkpoint = load_model(Path(f"experiments/T/p{p}/seed{seed}/model.pt"), device)
    use_pe = bool(checkpoint.get("use_pe", True))

    print("[*] Encoding train2 (benign) and test edges with GTAE...")
    z_train = embed_graph(model, train2, device, use_pe=use_pe, seed=seed)
    z_test = embed_graph(model, test, device, use_pe=use_pe, seed=seed)

    print("[*] Fitting IForest / OCSVM / HBOS / INNE on benign train2...")
    detectors = build_detectors(contamination=0.01, seed=seed)
    fit_detectors(detectors, z_train)

    benign = np.flatnonzero(test.y == 0)
    attack = np.flatnonzero(test.y == 1)
    rng = np.random.default_rng(seed)
    half = n_samples // 2
    chosen = np.concatenate(
        [rng.choice(benign, size=half, replace=False), rng.choice(attack, size=half, replace=False)]
    )
    rng.shuffle(chosen)

    pred, scores = predict_detectors(detectors, z_test[chosen])
    votes = np.sum([pred[name] for name in pred], axis=0)
    ensemble = (votes >= 2).astype(int)  # tie rule used in the report

    print("\n" + "-" * 96)
    print(
        f"{'flow':>8} | {'truth':>7} | {'attack':<18} | "
        f"{'IF':>7} | {'OCSVM':>7} | {'HBOS':>7} | {'INNE':>7} | {'vote':>4} | decision"
    )
    print("-" * 96)
    for i, idx in enumerate(chosen):
        truth = "ATTACK" if test.y[idx] == 1 else "BENIGN"
        attack_type = str(test.attack_type[idx])[:18]
        print(
            f"{int(test.flow_id[idx]):>8} | {truth:>7} | {attack_type:<18} | "
            f"{scores['IForest'][i]:7.3f} | {scores['OCSVM'][i]:7.3f} | "
            f"{scores['HBOS'][i]:7.3f} | {scores['INNE'][i]:7.3f} | "
            f"{int(votes[i]):>4} | {'ALERT' if ensemble[i] else 'NORMAL'}"
        )
    print("-" * 96)

    y = test.y[chosen]
    tp = int(((ensemble == 1) & (y == 1)).sum())
    fp = int(((ensemble == 1) & (y == 0)).sum())
    print(f"\nSelected-sample check: attacks {tp}/{half} alerted, benign {fp}/{half} false alarms.")
    print("Small sample only; canonical 3-seed metrics are in reports/seed_stats.md.")
    print("At p=8, matched FPR 6.56%: M1 11.54% TPR; P_paper 3.25%; paper 99.04%.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=10)
    parser.add_argument("--p", type=int, default=8)
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()
    run(n_samples=args.samples, p=args.p, seed=args.seed)
