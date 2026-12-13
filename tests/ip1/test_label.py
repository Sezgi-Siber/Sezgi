from datetime import datetime
from pathlib import Path

import pandas as pd

from sezgi.ip1.label import label_flows_distrinet


def _epoch_us(iso_ts: str) -> int:
    return int(datetime.fromisoformat(iso_ts).timestamp() * 1_000_000)


def test_wednesday_dos_hulk_heartbleed_attempted_and_benign() -> None:
    df = pd.DataFrame(
        [
            # Successful DoS Hulk (10:45 ADT, TCP, forward payload > 0)
            {
                "src_ip": "172.16.0.1",
                "src_port": 51000,
                "dst_ip": "192.168.10.50",
                "dst_port": 80,
                "protocol": 6,
                "start_epoch_us": _epoch_us("2017-07-05T10:45:00-03:00"),
                "totlen_fwd_pkts": 350.0,
            },
            # Attempted DoS Hulk (same window & IPs, TCP, zero forward payload)
            {
                "src_ip": "172.16.0.1",
                "src_port": 51001,
                "dst_ip": "192.168.10.50",
                "dst_port": 80,
                "protocol": 6,
                "start_epoch_us": _epoch_us("2017-07-05T10:45:05-03:00"),
                "totlen_fwd_pkts": 0.0,
            },
            # Heartbleed requires dst_port == 444 and dst_ip == 192.168.10.51
            {
                "src_ip": "172.16.0.1",
                "src_port": 51002,
                "dst_ip": "192.168.10.51",
                "dst_port": 444,
                "protocol": 6,
                "start_epoch_us": _epoch_us("2017-07-05T15:20:00-03:00"),
                "totlen_fwd_pkts": 512.0,
            },
            # Benign traffic from internal host during attack window
            {
                "src_ip": "192.168.10.5",
                "src_port": 51003,
                "dst_ip": "192.168.10.50",
                "dst_port": 80,
                "protocol": 6,
                "start_epoch_us": _epoch_us("2017-07-05T10:45:10-03:00"),
                "totlen_fwd_pkts": 200.0,
            },
        ]
    )
    out = label_flows_distrinet(
        df,
        day="wednesday",
        schedule_path=Path("configs/cicids2017_attack_windows.yaml"),
    )
    assert out.loc[0, "label_multiclass"] == "DoS Hulk"
    assert out.loc[0, "label_binary"] == "Attack"
    assert bool(out.loc[0, "is_attempted"]) is False

    assert out.loc[1, "label_multiclass"] == "DoS Hulk - Attempted"
    assert out.loc[1, "label_binary"] == "Attack"
    assert bool(out.loc[1, "is_attempted"]) is True

    assert out.loc[2, "label_multiclass"] == "Heartbleed"
    assert out.loc[2, "label_binary"] == "Attack"

    assert out.loc[3, "label_multiclass"] == "Benign"
    assert out.loc[3, "label_binary"] == "Benign"
    assert bool(out.loc[3, "is_attempted"]) is False


def test_friday_bot_and_portscan_without_payload_filter() -> None:
    df = pd.DataFrame(
        [
            {
                "src_ip": "192.168.10.17",
                "src_port": 45000,
                "dst_ip": "52.7.235.158",
                "dst_port": 8080,
                "protocol": 6,
                "start_epoch_us": _epoch_us("2017-07-07T10:00:00-03:00"),
                "totlen_fwd_pkts": 0.0,
            },
            {
                "src_ip": "172.16.0.1",
                "src_port": 45001,
                "dst_ip": "192.168.10.50",
                "dst_port": 22,
                "protocol": 6,
                "start_epoch_us": _epoch_us("2017-07-07T13:00:00-03:00"),
                "totlen_fwd_pkts": 0.0,
            },
        ]
    )
    out = label_flows_distrinet(
        df,
        day="friday",
        schedule_path=Path("configs/cicids2017_attack_windows.yaml"),
    )
    assert out.loc[0, "label_multiclass"] == "Bot - Attempted"
    assert bool(out.loc[0, "is_attempted"]) is True
    assert out.loc[1, "label_multiclass"] == "PortScan"
    assert bool(out.loc[1, "is_attempted"]) is False
