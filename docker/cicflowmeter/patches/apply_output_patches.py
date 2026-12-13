#!/usr/bin/env python3
"""Apply identical output-only and build-dependency patches to CICFlowMeter A & B.

STRICT INVARIANT:
This script MUST NOT alter any flow-construction, TCP termination, direction-assignment,
or feature-calculation formula. It only:
  1. Standardizes local jnetpcap Maven coordinate in build.gradle (build-only).
  2. Appends raw microsecond UTC epoch columns ('Start Epoch Us', 'End Epoch Us') to CSV
     output header and row serialization (output-format-only, bypassing local timezone).
  3. Allows optional CLI arguments args[2]=flowTimeoutUs and args[3]=activityTimeoutUs
     in Cmd.java (defaults remain 120000000L and 5000000L).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path


def patch_build_gradle(repo_root: Path) -> None:
    path = repo_root / "build.gradle"
    text = path.read_text(encoding="utf-8")
    pattern = re.compile(
        r"compile\s+group:\s*'[^']*jnetpcap[^']*',\s*name:\s*'jnetpcap',\s*version:\s*'[^']+'"
    )
    replacement = "compile group: 'org.jnetpcap', name: 'jnetpcap', version: '1.4.1'"
    new_text, count = pattern.subn(replacement, text, count=1)
    if count != 1:
        raise RuntimeError(f"Expected 1 jnetpcap dependency line in {path}, found {count}")
    path.write_text(new_text, encoding="utf-8")


def patch_flow_feature(repo_root: Path) -> None:
    path = repo_root / "src/main/java/cic/cs/unb/ca/jnetpcap/FlowFeature.java"
    text = path.read_text(encoding="utf-8")
    target = "HEADER = header.toString();"
    replacement = 'HEADER = header.toString() + ",Start Epoch Us,End Epoch Us";'
    if text.count(target) != 1:
        raise RuntimeError(f"Expected 1 occurrence of '{target}' in {path}")
    path.write_text(text.replace(target, replacement, 1), encoding="utf-8")


def patch_basic_flow(repo_root: Path) -> None:
    path = repo_root / "src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java"
    text = path.read_text(encoding="utf-8")
    target = "dump.append(getLabel());"
    replacement = (
        "dump.append(getLabel())"
        ".append(separator).append(flowStartTime)"
        ".append(separator).append(flowLastSeen);"
    )
    if text.count(target) != 1:
        raise RuntimeError(f"Expected 1 occurrence of '{target}' in {path}")
    path.write_text(text.replace(target, replacement, 1), encoding="utf-8")


def patch_cmd_timeouts(repo_root: Path) -> None:
    path = repo_root / "src/main/java/cic/cs/unb/ca/ifm/Cmd.java"
    text = path.read_text(encoding="utf-8")
    target = (
        "        long flowTimeout = 120000000L;\n"
        "        long activityTimeout = 5000000L;"
    )
    replacement = (
        "        long flowTimeout = (args.length >= 3) ? Long.parseLong(args[2]) : 120000000L;\n"
        "        long activityTimeout = (args.length >= 4) ? Long.parseLong(args[3]) : 5000000L;"
    )
    normalized = text.replace("\r\n", "\n")
    if normalized.count(target) != 1:
        raise RuntimeError(f"Expected 1 timeout declaration block in {path}")
    path.write_text(normalized.replace(target, replacement, 1), encoding="utf-8")


def main() -> None:
    repo_root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    patch_build_gradle(repo_root)
    patch_flow_feature(repo_root)
    patch_basic_flow(repo_root)
    patch_cmd_timeouts(repo_root)
    print("Applied identical output-only and build patches successfully.")


if __name__ == "__main__":
    main()
