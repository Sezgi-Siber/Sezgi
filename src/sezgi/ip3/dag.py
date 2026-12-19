"""Pure-Python 66-node deterministic feature dependency DAG for IP3 error propagation analysis."""

from __future__ import annotations

from collections import deque

import numpy as np

from sezgi.ip2.injection.propagation import PHYSICAL_DEPENDENCIES
from sezgi.ip3.config import IP3Config

# Deterministic CICFlowMeter V4 formula dependencies (strict superset of IP2 PHYSICAL_DEPENDENCIES).
# Only algebraic/formula calculation edges are included so clean-descendant penalties stay sharp.
CANONICAL_DAG_EDGES: dict[str, tuple[str, ...]] = {
    "flow_duration": ("flow_byts_s", "flow_pkts_s", "fwd_pkts_s", "bwd_pkts_s"),
    "tot_fwd_pkts": (
        "down_up_ratio",
        "flow_pkts_s",
        "fwd_pkts_s",
        "fwd_pkt_len_mean",
        "fwd_seg_size_avg",
        "pkt_len_mean",
        "pkt_size_avg",
        "fwd_header_len",
    ),
    "tot_bwd_pkts": (
        "down_up_ratio",
        "flow_pkts_s",
        "bwd_pkts_s",
        "bwd_pkt_len_mean",
        "bwd_seg_size_avg",
        "pkt_len_mean",
        "pkt_size_avg",
        "bwd_header_len",
    ),
    "totlen_fwd_pkts": (
        "flow_byts_s",
        "fwd_pkt_len_mean",
        "fwd_seg_size_avg",
        "pkt_len_mean",
        "pkt_size_avg",
    ),
    "totlen_bwd_pkts": (
        "flow_byts_s",
        "bwd_pkt_len_mean",
        "bwd_seg_size_avg",
        "pkt_len_mean",
        "pkt_size_avg",
    ),
    "fwd_pkt_len_mean": ("fwd_seg_size_avg",),
    "bwd_pkt_len_mean": ("bwd_seg_size_avg",),
    "pkt_len_mean": ("pkt_size_avg",),
    "pkt_len_std": ("pkt_len_var",),
    "fwd_pkt_len_min": ("pkt_len_min",),
    "bwd_pkt_len_min": ("pkt_len_min",),
    "fwd_pkt_len_max": ("pkt_len_max",),
    "bwd_pkt_len_max": ("pkt_len_max",),
    "fwd_pkts_s": ("flow_pkts_s",),
    "bwd_pkts_s": ("flow_pkts_s",),
    "fwd_iat_tot": ("fwd_iat_mean",),
    "bwd_iat_tot": ("bwd_iat_mean",),
    "fwd_psh_flags": ("psh_flag_cnt",),
    "bwd_psh_flags": ("psh_flag_cnt",),
    "fwd_urg_flags": ("urg_flag_cnt",),
    "bwd_urg_flags": ("urg_flag_cnt",),
    "fwd_seg_size_min": ("fwd_header_len",),
}


def _kahn_topological_sort(
    nodes: tuple[str, ...],
    edges: dict[str, tuple[str, ...]],
) -> tuple[str, ...]:
    """Validate strict acyclicity via Kahn's algorithm and return deterministic topological order."""
    node_set = set(nodes)
    in_deg: dict[str, int] = {n: 0 for n in nodes}
    adj: dict[str, list[str]] = {n: [] for n in nodes}

    for src, targets in edges.items():
        if src not in node_set:
            raise ValueError(f"Unknown source node '{src}' outside verifiable feature set.")
        for dst in targets:
            if dst not in node_set:
                raise ValueError(f"Unknown target node '{dst}' outside verifiable feature set.")
            if dst == src:
                raise ValueError(f"Self-loop cycle detected on node '{src}'.")
            if dst not in adj[src]:
                adj[src].append(dst)
                in_deg[dst] += 1

    queue: deque[str] = deque(n for n in nodes if in_deg[n] == 0)
    order: list[str] = []
    while queue:
        u = queue.popleft()
        order.append(u)
        for v in adj[u]:
            in_deg[v] -= 1
            if in_deg[v] == 0:
                queue.append(v)

    if len(order) != len(nodes):
        cyclic = sorted(n for n in nodes if in_deg[n] > 0)
        raise ValueError(f"Cycle detected in feature dependency DAG involving nodes: {cyclic}")
    return tuple(order)


class FeatureDependencyDAG:
    """Directed acyclic feature dependency graph with precomputed NumPy reachability matrices."""

    def __init__(
        self,
        nodes: tuple[str, ...],
        edges: dict[str, tuple[str, ...]],
        verifiable_groups: dict[str, tuple[str, ...]],
    ) -> None:
        if len(set(nodes)) != len(nodes):
            raise ValueError("DAG nodes must be unique.")

        self.nodes: tuple[str, ...] = tuple(nodes)
        self.node_to_idx: dict[str, int] = {n: i for i, n in enumerate(self.nodes)}
        self.edges: dict[str, tuple[str, ...]] = {
            src: tuple(dict.fromkeys(targets)) for src, targets in edges.items()
        }
        self.topological_order: tuple[str, ...] = _kahn_topological_sort(self.nodes, self.edges)

        # Group mappings (7 fixed verifiable groups)
        self.group_names_7: tuple[str, ...] = tuple(verifiable_groups.keys())
        self.feature_to_group: dict[str, str] = {}
        for grp, feats in verifiable_groups.items():
            for feat in feats:
                self.feature_to_group[feat] = grp
        if set(self.feature_to_group.keys()) != set(self.nodes):
            raise ValueError("verifiable_groups must cover every DAG node exactly once.")

        n = len(self.nodes)
        adj_mat = np.zeros((n, n), dtype=bool)
        for src, targets in self.edges.items():
            i = self.node_to_idx[src]
            for dst in targets:
                adj_mat[i, self.node_to_idx[dst]] = True

        # Transitive closure (Floyd-Warshall on 66x66 boolean matrix is exact & instantaneous)
        desc = adj_mat.copy()
        for k in range(n):
            desc |= desc[:, k : k + 1] & desc[k : k + 1, :]

        self.desc_matrix: np.ndarray = desc  # desc_matrix[u, v] == True iff v in Descendants(u)
        self.reach_matrix: np.ndarray = desc | np.eye(n, dtype=bool)  # R_det(u) = {u} U Descendants(u)
        self.anc_matrix: np.ndarray = desc.T.copy()  # anc_matrix[v, u] == True iff u in Ancestors(v)
        self.in_degrees: np.ndarray = adj_mat.sum(axis=0).astype(np.int32)

        # Group indicator matrix (7, 66) for fast vectorized group scoring
        self.group_indicator: np.ndarray = np.zeros((len(self.group_names_7), n), dtype=bool)
        for g_idx, grp in enumerate(self.group_names_7):
            for feat in verifiable_groups[grp]:
                self.group_indicator[g_idx, self.node_to_idx[feat]] = True

    def descendants(self, node: str) -> frozenset[str]:
        """Return strict descendants of `node` in G."""
        idx = self.node_to_idx[node]
        return frozenset(self.nodes[j] for j in np.where(self.desc_matrix[idx])[0])

    def ancestors(self, node: str) -> frozenset[str]:
        """Return strict ancestors of `node` in G."""
        idx = self.node_to_idx[node]
        return frozenset(self.nodes[j] for j in np.where(self.anc_matrix[idx])[0])

    def reachability_set(self, node: str) -> frozenset[str]:
        """Return R_det(node) = {node} U Descendants(node)."""
        idx = self.node_to_idx[node]
        return frozenset(self.nodes[j] for j in np.where(self.reach_matrix[idx])[0])

    def in_degree(self, node: str) -> int:
        """Return direct in-degree of `node` in G."""
        return int(self.in_degrees[self.node_to_idx[node]])

    def assert_superset_of_ip2_physical_dependencies(self) -> None:
        """Verify every IP2 physical propagation edge is captured in the IP3 DAG."""
        for root, deps in PHYSICAL_DEPENDENCIES.items():
            desc = self.descendants(root)
            missing = [d for d in deps if d not in desc]
            if missing:
                raise ValueError(
                    f"IP3 DAG missing IP2 PHYSICAL_DEPENDENCIES edge(s) from '{root}': {missing}"
                )


def build_feature_dependency_dag(cfg: IP3Config) -> FeatureDependencyDAG:
    """Build and validate the canonical 66-node CICFlowMeter V4 feature dependency DAG."""
    dag = FeatureDependencyDAG(
        nodes=cfg.verifiable_66,
        edges=CANONICAL_DAG_EDGES,
        verifiable_groups=cfg.verifiable_groups,
    )
    dag.assert_superset_of_ip2_physical_dependencies()
    return dag
