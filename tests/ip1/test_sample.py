import pandas as pd

from sezgi.ip1.sample import build_verification_sample


def _make_synthetic_pool(
    n_test_exceed: int,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    rows_b, pairs, flags, manifest = [], [], [], []
    for i in range(1800):
        split = "train" if i < 1000 else ("val" if i < 1300 else "test")
        label = "DoS Hulk" if i % 3 == 0 else "Benign"
        proto = 6 if i % 5 != 0 else 17
        uid_b, uid_a, pid = f"b{i}", f"a{i}", f"p{i}"
        rows_b.append({"flow_uid": uid_b, "label_multiclass": label, "protocol": proto})
        pairs.append({"pair_id": pid, "flow_uid_a": uid_a, "flow_uid_b": uid_b})
        exceed = (split == "test" and (i - 1300) < n_test_exceed) or (split != "test" and i % 4 == 0)
        flags.append({"pair_id": pid, "has_delta_exceed": exceed})
        manifest.append(
            {"flow_uid": uid_b, "extractor": "extractor_b", "group_id": f"g{i}", "split": split}
        )
    unmatched_a = pd.DataFrame(
        {
            "flow_uid": ["app1", "app2", "other1"],
            "unmatched_reason": ["tcp_appendix", "tcp_appendix", "no_candidate"],
        }
    )
    return (
        pd.DataFrame(pairs),
        pd.DataFrame(flags),
        pd.DataFrame(manifest),
        pd.DataFrame(rows_b),
        unmatched_a,
    )


def test_sampling_separates_unbiased_and_error_enriched_and_hits_targets() -> None:
    args = _make_synthetic_pool(n_test_exceed=160)
    out = build_verification_sample(
        *args,
        min_total=1000,
        test_unbiased_min=300,
        test_delta_exceed_target=100,
        appendix_sample_max=10,
        random_seed=42,
    )
    sp = out.sampled_pairs
    assert len(sp) >= 1000
    assert sp["pair_id"].is_unique
    assert set(sp["sample_kind"].unique()) <= {"unbiased", "error_enriched"}

    test_unbiased = sp[(sp["split"] == "test") & (sp["sample_kind"] == "unbiased")]
    assert len(test_unbiased) >= 300

    test_exceed = sp[(sp["split"] == "test") & (sp["has_delta_exceed"])]
    assert len(test_exceed) >= 100
    assert out.report["test_delta_exceed_shortfall"] == 0
    assert len(out.sampled_appendixes) == 2
    assert set(out.sampled_appendixes["unmatched_reason"]) == {"tcp_appendix"}


def test_sampling_reports_transparent_shortfall_when_fewer_than_100_exceed_exist() -> None:
    args = _make_synthetic_pool(n_test_exceed=25)
    out = build_verification_sample(
        *args,
        min_total=1000,
        test_unbiased_min=300,
        test_delta_exceed_target=100,
        random_seed=42,
    )
    assert out.report["test_delta_exceed_achieved"] == 25
    assert out.report["test_delta_exceed_shortfall"] == 75
    assert out.report["test_unbiased_count"] >= 300


def test_sampler_fallback_never_tags_depleted_test_rows_as_unbiased() -> None:
    # Review Issue #10: when train+val < min_total, extra draws from remaining test must NOT be tagged unbiased
    rows_b, pairs, flags, manifest = [], [], [], []
    for i in range(400):
        split = "train" if i < 50 else ("val" if i < 80 else "test")
        uid_b, uid_a, pid = f"b{i}", f"a{i}", f"p{i}"
        rows_b.append({"flow_uid": uid_b, "label_multiclass": "Benign", "protocol": 6})
        pairs.append({"pair_id": pid, "flow_uid_a": uid_a, "flow_uid_b": uid_b})
        exceed = split == "test" and (i - 80) < 120
        flags.append({"pair_id": pid, "has_delta_exceed": exceed})
        manifest.append(
            {"flow_uid": uid_b, "extractor": "extractor_b", "group_id": f"g{i}", "split": split}
        )
    unmatched_a = pd.DataFrame(columns=["flow_uid", "unmatched_reason"])
    out = build_verification_sample(
        pd.DataFrame(pairs),
        pd.DataFrame(flags),
        pd.DataFrame(manifest),
        pd.DataFrame(rows_b),
        unmatched_a,
        min_total=350,
        test_unbiased_min=100,
        test_delta_exceed_target=100,
        random_seed=42,
    )
    sp = out.sampled_pairs
    test_unbiased = sp[(sp["split"] == "test") & (sp["sample_kind"] == "unbiased")]
    # Strictly Stage 1 count (100), never inflated with post-enrichment depleted test rows
    assert len(test_unbiased) == 100
