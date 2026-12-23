"""Vectorized T1 consistency rules for the canonical CICFlowMeter feature schema."""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass

import numpy as np
import pandas as pd
import yaml

from sezgi.ip3.config import IP3Config
from sezgi.ip3.interfaces import RuleEvaluationResult


_RULE_IDS = tuple(f"R{i:02d}" for i in range(1, 49))


@dataclass(frozen=True)
class _RuleSpec:
    features: tuple[str, ...]
    indices: tuple[int, ...]
    protocol: str
    absolute_tolerance: float
    relative_tolerance: float
    saturation_floor: float
    saturation_multiplier: float
    weight: float


def _checked(distance: np.ndarray, *operands: np.ndarray) -> np.ndarray:
    """An applicable clause with an unavailable operand has unit severity."""
    for operand in operands:
        distance = np.where(np.isfinite(operand), distance, np.inf)
    return distance


def _quotient(
    numerator: np.ndarray, denominator: np.ndarray, applies: np.ndarray
) -> np.ndarray:
    """Leave inapplicable rows neutral without evaluating their division."""
    return np.divide(
        numerator, denominator, out=np.zeros_like(numerator), where=applies
    )


class ConsistencyRuleEngine:
    """Evaluate the 48 fixed rule columns and attribute their evidence to 66 features."""

    def __init__(self, cfg: IP3Config, *, enable_r33: bool = False) -> None:
        self._feature_names = cfg.verifiable_66
        self._schema_names = cfg.schema_universe_67
        self._protocol_column = cfg.protocol_column
        self._enable_r33 = bool(enable_r33)

        raw = cfg.paths["consistency_rules_contract"].read_bytes()
        catalog = yaml.safe_load(raw)
        rules = catalog["rules"]
        if (
            cfg.expected_rule_count != len(_RULE_IDS)
            or tuple(rule["id"] for rule in rules) != _RULE_IDS
        ):
            raise ValueError(
                "The consistency catalog must define R01 through R48 in order."
            )
        self._rules_sha256 = hashlib.sha256(raw).hexdigest()

        indices = {feature: j for j, feature in enumerate(self._feature_names)}
        specs = []
        for entry in rules:
            rule_id = entry["id"]
            features = tuple(entry["features"])
            if (
                not features
                or len(features) != len(set(features))
                or not set(features).issubset(indices)
            ):
                raise ValueError(
                    f"{rule_id} features must be unique canonical verifiable names."
                )
            protocol = entry["protocol_condition"]
            if protocol not in {"all", "tcp", "udp"}:
                raise ValueError(
                    f"Unknown protocol condition in {rule_id}: {protocol!r}."
                )
            tolerance = entry["tolerance"]
            scale = entry["saturation_scale"]
            absolute = float(tolerance["absolute"])
            relative = float(tolerance["relative"])
            floor = float(scale["floor"])
            multiplier = float(scale["tolerance_multiplier"])
            if (
                not all(
                    math.isfinite(x) and x >= 0
                    for x in (absolute, relative, floor, multiplier)
                )
                or floor == 0
            ):
                raise ValueError(f"Invalid tolerance or saturation scale in {rule_id}.")
            specs.append(
                _RuleSpec(
                    features,
                    tuple(indices[feature] for feature in features),
                    protocol,
                    absolute,
                    relative,
                    floor,
                    multiplier,
                    1.0 / math.sqrt(len(features)),
                )
            )
        self._specs = tuple(specs)

    @property
    def rule_ids(self) -> tuple[str, ...]:
        return _RULE_IDS

    @property
    def enable_r33(self) -> bool:
        return self._enable_r33

    @property
    def rules_sha256(self) -> str:
        return self._rules_sha256

    def evaluate(
        self, df: pd.DataFrame, *, enable_r33: bool | None = None
    ) -> RuleEvaluationResult:
        r33_enabled = self.enable_r33 if enable_r33 is None else bool(enable_r33)
        missing = [name for name in self._schema_names if name not in df.columns]
        if missing:
            raise ValueError(f"Missing required IP3 rule columns: {missing}")
        duplicates = df.columns[df.columns.duplicated()].intersection(
            self._schema_names
        )
        if len(duplicates):
            raise ValueError(f"Duplicate IP3 rule columns: {duplicates.tolist()}")

        # Read only the 67 schema fields. Columns of nullable numeric dtype are
        # converted through pandas so that missing values enter as NaN.
        columns = {
            name: df[name].to_numpy(dtype=np.float64, na_value=np.nan, copy=False)
            for name in self._schema_names
        }
        violations = np.zeros((len(df), len(self.rule_ids)), dtype=np.float64)
        # Invalid arithmetic from extreme inputs becomes a saturated clause.
        # The masks explicitly skip undefined ratios and documented exceptions.
        with np.errstate(
            over="ignore", invalid="ignore", divide="ignore", under="ignore"
        ):
            self._evaluate_rules(columns, violations, r33_enabled)

        suspicion = np.zeros((len(df), len(self._feature_names)), dtype=np.float64)
        counts = np.zeros(suspicion.shape, dtype=np.int32)
        for k, spec in enumerate(self._specs):
            rule_severity = violations[:, k]
            evidence = spec.weight * rule_severity
            positive = rule_severity > 0.0
            for j in spec.indices:
                # Incremental form of 1 - product(1 - evidence), preserving
                # contributions too small to survive subtraction from 1.
                suspicion[:, j] += (1.0 - suspicion[:, j]) * evidence
                counts[:, j] += positive

        return RuleEvaluationResult(
            violations=violations,
            rule_ids=self.rule_ids,
            feature_names=self._feature_names,
            feature_suspicion=suspicion,
            feature_violation_count=counts,
            r33_enabled=r33_enabled,
            rules_sha256=self.rules_sha256,
        )

    def _evaluate_rules(
        self, x: dict[str, np.ndarray], out: np.ndarray, r33_enabled: bool
    ) -> None:
        protocol = x[self._protocol_column]
        tcp = protocol == 6
        protocols = {"all": True, "tcp": tcp, "udp": protocol == 17}

        def store(
            rule: int,
            excess: np.ndarray,
            tau: np.ndarray | float,
            applies: np.ndarray | bool,
        ) -> None:
            spec = self._specs[rule - 1]
            kappa = np.maximum(spec.saturation_floor, spec.saturation_multiplier * tau)
            severity = np.minimum(
                np.log1p(np.maximum(excess, 0.0)) / np.log1p(kappa), 1.0
            )
            severity = np.where(np.isfinite(severity), severity, 1.0)
            severity = np.where(applies & protocols[spec.protocol], severity, 0.0)
            np.maximum(out[:, rule - 1], severity, out=out[:, rule - 1])

        def record(
            rule: int,
            distance: np.ndarray,
            *,
            applies: np.ndarray | bool = True,
            exact: bool = False,
        ) -> None:
            tau = 0.0 if exact else self._specs[rule - 1].absolute_tolerance
            store(rule, distance - tau, tau, applies)

        def fields(rule: int) -> tuple[np.ndarray, ...]:
            return tuple(x[key] for key in self._specs[rule - 1].features)

        def compare(
            rule: int,
            observed: np.ndarray,
            expected: np.ndarray,
            reference: np.ndarray,
            *,
            two_sided: bool,
            applies: np.ndarray | bool,
        ) -> None:
            spec = self._specs[rule - 1]
            tau = spec.absolute_tolerance
            if spec.relative_tolerance:
                tau = np.maximum(tau, spec.relative_tolerance * reference)
            # Subtract the tolerance endpoint in one operation. Subtracting
            # the reference first can flag the rounded endpoint itself.
            excess = observed - (expected + tau)
            if two_sided:
                excess = np.maximum(excess, (expected - tau) - observed)
            store(rule, _checked(excess, observed, expected), tau, applies)

        def equal(
            rule: int,
            observed: np.ndarray,
            expected: np.ndarray,
            applies: np.ndarray | bool = True,
        ) -> None:
            compare(
                rule,
                observed,
                expected,
                np.abs(expected),
                two_sided=True,
                applies=applies,
            )

        def zero(
            rule: int, *values: np.ndarray, applies: np.ndarray | bool = True
        ) -> None:
            for value in values:
                record(rule, np.abs(value), applies=applies, exact=True)

        n_fwd, n_bwd = x["tot_fwd_pkts"], x["tot_bwd_pkts"]
        n_total = n_fwd + n_bwd
        fwd_bytes, bwd_bytes = x["totlen_fwd_pkts"], x["totlen_bwd_pkts"]
        total_bytes = fwd_bytes + bwd_bytes
        duration = x["flow_duration"]
        finite_duration = np.isfinite(duration)
        no_backward = n_bwd == 0.0
        fwd_header, bwd_header = x["fwd_header_len"], x["bwd_header_len"]
        not_enough_fwd_iat, not_enough_bwd_iat = n_fwd <= 1.0, n_bwd <= 1.0

        # R01–R10: scalar domains, integer tolerance and pinned URG counters.
        for rule in range(1, 10):
            lower = 1.0 if rule == 2 else 0.0
            for value in fields(rule):
                record(rule, _checked(lower - value, value), exact=True)
                if rule in {2, 3, 6, 9}:
                    equal(rule, value, np.rint(value))
        zero(9, bwd_header, applies=no_backward)
        zero(10, *fields(10))

        # R11–R21: order, variance and degenerate distributions.
        empty_distributions = {
            12: no_backward,
            14: n_total == 1.0,
            15: not_enough_fwd_iat,
            16: not_enough_bwd_iat,
        }
        for rule in range(11, 19):
            low, mean, high = fields(rule)
            empty = empty_distributions.get(rule, False)
            applies = np.logical_not(empty)
            compare(rule, low, mean, high, two_sided=False, applies=applies)
            compare(rule, mean, high, high, two_sided=False, applies=applies)
            zero(rule, low, mean, high, applies=empty)

        variance, std = fields(19)
        compare(19, variance, np.square(std), variance, two_sided=True, applies=True)
        for rule in (20, 21):
            values = fields(rule)
            flat_range = self._specs[rule - 1].absolute_tolerance
            for start in range(0, len(values), 3):
                low, high, std = values[start : start + 3]
                in_range = (
                    np.isfinite(low) & np.isfinite(high) & (high - low <= flat_range)
                )
                record(rule, _checked(std, std), applies=in_range)
        zero(21, x["flow_iat_std"], applies=n_total <= 2.0)

        # R22–R28: aggregate/partition relationships in length statistics.
        all_min, all_max = x["pkt_len_min"], x["pkt_len_max"]
        fwd_min, fwd_max = x["fwd_pkt_len_min"], x["fwd_pkt_len_max"]
        bwd_min, bwd_max = x["bwd_pkt_len_min"], x["bwd_pkt_len_max"]
        min_direction = _checked(np.minimum(fwd_min, bwd_min), fwd_min, bwd_min)
        max_direction = _checked(np.maximum(fwd_max, bwd_max), fwd_max, bwd_max)
        compare(
            22, all_min, min_direction, all_min, two_sided=False, applies=n_bwd > 0.0
        )
        compare(
            22, max_direction, all_max, all_max, two_sided=False, applies=n_bwd > 0.0
        )
        equal(22, all_min, fwd_min, no_backward)
        equal(22, all_max, fwd_max, no_backward)

        fwd_mean, bwd_mean, mean = (
            x["fwd_pkt_len_mean"],
            x["bwd_pkt_len_mean"],
            x["pkt_len_mean"],
        )
        for rule, observed, numerator, denominator in (
            (23, fwd_mean, fwd_bytes, n_fwd),
            (24, bwd_mean, bwd_bytes, n_bwd),
            (27, mean, total_bytes, n_total),
        ):
            applies = np.isfinite(denominator) & (denominator > 0.0)
            equal(rule, observed, _quotient(numerator, denominator, applies), applies)
        zero(24, bwd_mean, applies=no_backward)
        equal(25, x["fwd_seg_size_avg"], fwd_mean)
        equal(26, x["bwd_seg_size_avg"], bwd_mean)
        equal(28, x["pkt_size_avg"], mean)

        # R29–R33: rates and the D-IP3-5 switch.
        fwd_rate, bwd_rate, pkt_rate = (
            x["fwd_pkts_s"],
            x["bwd_pkts_s"],
            x["flow_pkts_s"],
        )
        byte_rate = x["flow_byts_s"]
        seconds = duration / 1_000_000.0
        positive_duration = finite_duration & (duration > 0.0)
        can_divide = positive_duration & (seconds > 0.0)
        for rule, observed, numerator in (
            (29, byte_rate, total_bytes),
            (30, pkt_rate, n_total),
            (31, fwd_rate, n_fwd),
            (31, bwd_rate, n_bwd),
        ):
            ref = _quotient(numerator, seconds, can_divide)
            ref = np.where(positive_duration & ~can_divide, np.inf, ref)
            equal(rule, observed, ref, positive_duration)
        rates_finite = (
            np.isfinite(pkt_rate) & np.isfinite(fwd_rate) & np.isfinite(bwd_rate)
        )
        equal(32, pkt_rate, fwd_rate + bwd_rate, rates_finite)
        if r33_enabled:
            applies = np.isfinite(n_fwd) & (n_fwd > 0.0)
            equal(33, x["down_up_ratio"], _quotient(n_bwd, n_fwd, applies), applies)

        # R34–R39: duration bounds and directional IAT means.
        valid_duration = finite_duration & (duration >= 0.0)
        for rule, names in (
            (34, ("fwd_iat_tot",)),
            (35, ("bwd_iat_tot",)),
            (36, ("flow_iat_max",)),
            (37, ("idle_max", "active_max")),
        ):
            for name in names:
                compare(
                    rule,
                    x[name],
                    duration,
                    duration,
                    two_sided=False,
                    applies=valid_duration,
                )
        zero(35, x["bwd_iat_tot"], applies=not_enough_bwd_iat)
        for rule, n, prefix, short in (
            (38, n_fwd, "fwd_iat", not_enough_fwd_iat),
            (39, n_bwd, "bwd_iat", not_enough_bwd_iat),
        ):
            total = x[f"{prefix}_tot"]
            mean = x[f"{prefix}_mean"]
            zero(
                rule,
                total,
                mean,
                x[f"{prefix}_std"],
                x[f"{prefix}_max"],
                x[f"{prefix}_min"],
                applies=short,
            )
            applies = np.isfinite(n) & (n >= 2.0)
            equal(rule, mean, _quotient(total, n - 1.0, applies), applies)

        # R40–R46: protocol headers, TCP windows and flag bounds.
        udp_flags = fields(40)
        flag_abs_sum = sum(np.abs(flag) for flag in udp_flags)
        record(40, flag_abs_sum)
        fwd_window, bwd_window = fields(41)
        zero(41, fwd_window, bwd_window)
        record(42, _checked(np.maximum(-fwd_window, fwd_window - 65535.0), fwd_window))
        record(
            42,
            _checked(np.maximum(-bwd_window, bwd_window - 65535.0), bwd_window),
            applies=~(no_backward & (bwd_window == -1.0)),
        )

        min_fwd_segment = x["fwd_seg_size_min"]
        record(
            43,
            _checked(
                n_fwd * min_fwd_segment - fwd_header, n_fwd, min_fwd_segment, fwd_header
            ),
        )
        for header, count in ((fwd_header, n_fwd), (bwd_header, n_bwd)):
            record(44, _checked(20.0 * count - header, count, header))
            equal(45, header, 8.0 * count)
        fwd_psh, bwd_psh, psh = (
            x["fwd_psh_flags"],
            x["bwd_psh_flags"],
            x["psh_flag_cnt"],
        )
        record(
            46, _checked(fwd_psh + bwd_psh - psh, fwd_psh, bwd_psh, psh), applies=tcp
        )
        for name in self._specs[45].features:
            if name not in {"tot_fwd_pkts", "tot_bwd_pkts", "fwd_act_data_pkts"}:
                record(46, _checked(x[name] - n_total, x[name], n_fwd, n_bwd))
        active_data = x["fwd_act_data_pkts"]
        record(46, _checked(active_data - n_fwd, active_data, n_fwd))

        # R47–R48: dataset-specific physical bounds.
        fractional = (duration > 0.0) & (duration < 1.0)
        record(
            47,
            np.minimum(duration, 1.0 - duration),
            applies=fractional & (n_total >= 2.0),
        )
        record(48, byte_rate - 12_500_000_000.0, applies=np.isfinite(byte_rate))
        for maximum in (all_max, fwd_max, bwd_max):
            record(48, _checked(maximum - 65535.0, maximum))
