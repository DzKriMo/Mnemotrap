from mnemotrap.evaluation.detection import Sample, auc, interval


def test_auc_counts_ties_as_half() -> None:
    samples = [Sample(0, True, 0.9), Sample(0, True, 0.5), Sample(1, False, 0.5)]
    assert auc(samples) == 0.75
    assert auc(samples[:2]) is None


def test_interval_draws_whole_seeds() -> None:
    """Every seed has one session of each kind, so no draw lacks a class. Drawing
    sessions one by one would sometimes leave a single seed without one."""
    alike = [Sample(seed, label, 0.5 + label / 10) for seed in range(8) for label in (True, False)]
    assert interval(alike, 200) == (1.0, 1.0)

    mixed = [
        Sample(0, True, 0.9),
        Sample(0, False, 0.1),
        Sample(1, True, 0.1),
        Sample(1, False, 0.9),
    ]
    assert auc(mixed) == 0.5
    assert interval(mixed, 200) == (0.0, 1.0)
