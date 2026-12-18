from __future__ import annotations

import json
import math
import statistics
from typing import Iterable


def compute_triage_metrics(
    *,
    baseline_false_positives: int,
    triage_false_positives: int,
    latencies_ms: Iterable[float],
    vlm_attempts: int,
    vlm_schema_failures: int,
) -> dict[str, float]:
    sorted_lat = sorted(latencies_ms)
    if not sorted_lat:
        p95 = 0.0
    else:
        idx = max(0, math.ceil(0.95 * len(sorted_lat)) - 1)
        p95 = sorted_lat[idx]

    fp_reduction_pct = (
        0.0
        if baseline_false_positives <= 0
        else ((baseline_false_positives - triage_false_positives) / baseline_false_positives) * 100.0
    )
    schema_failure_rate = 0.0 if vlm_attempts <= 0 else vlm_schema_failures / vlm_attempts

    return {
        "false_positive_reduction_pct": round(fp_reduction_pct, 2),
        "p95_frame_to_triage_ms": round(p95, 2),
        "mean_frame_to_triage_ms": round(statistics.mean(sorted_lat), 2) if sorted_lat else 0.0,
        "vlm_schema_failure_rate": round(schema_failure_rate, 4),
    }


if __name__ == "__main__":
    sample = compute_triage_metrics(
        baseline_false_positives=40,
        triage_false_positives=9,
        latencies_ms=[410, 480, 520, 610, 790, 950, 1120, 1340, 1480, 1620],
        vlm_attempts=50,
        vlm_schema_failures=2,
    )
    print(json.dumps(sample, indent=2))