"""Synthetic detector evaluation with bounded local timing."""

from dataclasses import dataclass
from math import ceil
from statistics import median
from time import perf_counter_ns

from myshield.inspection.local import InspectionStatus, LocalInspector


@dataclass(frozen=True, slots=True)
class Sample:
    text: str
    sensitive: bool


SAMPLES = (
    Sample("ordinary synthetic notes", False),
    Sample("reference ABC123456789", False),
    Sample("-----BEGIN PUBLIC KEY-----", False),
    Sample("AKIA" + "A" * 16, True),
    Sample("gh" + "p_" + "B" * 36, True),
    Sample("-----BEGIN " + "PRIVATE KEY-----", True),
    Sample("MS_TEST_" + "SECRET_ABCDEFGH", True),
)


def evaluate_inspection(repeats: int) -> dict[str, int | float]:
    if not 1 <= repeats <= 1000:
        raise ValueError("Repeats must be between 1 and 1000")
    inspector = LocalInspector()
    true_positive = false_positive = true_negative = false_negative = errors = 0
    timings: list[float] = []
    for iteration in range(repeats):
        for sample in SAMPLES:
            start = perf_counter_ns()
            result = inspector.inspect(sample.text)
            timings.append((perf_counter_ns() - start) / 1000)
            if iteration != 0:
                continue
            if result.status is InspectionStatus.ERROR:
                errors += 1
            elif result.status is InspectionStatus.BLOCKED:
                if sample.sensitive:
                    true_positive += 1
                else:
                    false_positive += 1
            elif sample.sensitive:
                false_negative += 1
            else:
                true_negative += 1
    timings.sort()
    return {
        "true_positive": true_positive,
        "false_positive": false_positive,
        "true_negative": true_negative,
        "false_negative": false_negative,
        "errors": errors,
        "p50_microseconds": median(timings),
        "p95_microseconds": timings[ceil(len(timings) * 0.95) - 1],
    }
