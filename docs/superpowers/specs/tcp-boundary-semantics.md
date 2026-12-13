# Source-Verified TCP Flow Boundary and Feature Semantics (Extractors A & B)

Verified directly against Java source code in:
- **Extractor A (Original CICFlowMeter, fork base):** `ahlashkari/CICFlowMeter` @ `9d91f721cc3ef588f0d82ec0f19970660904812b` (2021-03-07)
- **Extractor B (Engelen et al. WTMC 2021 Fixed):** `GintsEngelen/CICFlowMeter` @ `acf4e47ca6cb186aaffc700de1bcbe87cab11c4a` (2021-07-14)

Both commits share an **identical** `FlowFeature.java` (84 CSV columns); only `BasicFlow.java`, `FlowGenerator.java`, `PcapReader.java`, and `build.gradle` differ between them.

## 1. Flow Timeout & Activity Timeout Semantics

| Parameter | Value in `Cmd.java` | Source Mechanism |
|---|---|---|
| `flowTimeout` | `120_000_000` µs (120 s) | Checked on arrival of a packet for an active flow: `(currentTimestamp - flow.getFlowStartTime()) > flowTimeOut` |
| `activityTimeout` | `5_000_000` µs (5 s) | Passed into `BasicFlow.updateActiveIdleTime(currentTimestamp, flowActivityTimeOut)`; gaps `> 5 s` close an active period and record an idle period |

## 2. TCP Termination Semantics (`FlowGenerator.java:addPacket`)

### Extractor A (`9d91f721` — Original)
1. **Single FIN closes immediately:** On `else if (packet.hasFlagFIN())`, the packet is added to `flow`, `onFlowGenerated(flow)` is called immediately, and `currentFlows.remove(id)` removes the flow. Subsequent FIN/ACK or final ACK packets from the opposite side open a brand-new short flow (**TCP appendix** — E2 boundary error).
2. **RST ignored:** There is no `hasFlagRST()` branch; RST packets are treated like ordinary packets and never mark the flow for termination.
3. **Timeout restart:** On `(currentTimestamp - flow.getFlowStartTime()) > flowTimeOut`, the previous flow is flushed only if `flow.packetCount() > 1`, and the new flow always preserves `(flow.getSrc(), flow.getDst(), flow.getSrcPort(), flow.getDstPort())`.

### Extractor B (`acf4e47c` — Engelen et al. 2021)
1. **Mutual FIN required:** On `else if (packet.hasFlagFIN())`, `flow.updateActiveIdleTime(...)` and `flow.addPacket(packet)` run; `flow.setTcpFlowToBeTerminated(true)` is set **only if** `flow.getFwdFINFlags() > 0 && flow.getBwdFINFlags() > 0`.
2. **RST marks termination:** On `else if (packet.hasFlagRST())`, `flow.updateActiveIdleTime(...)` and `flow.addPacket(packet)` run, and `flow.setTcpFlowToBeTerminated(true)` is set regardless of direction.
3. **Deferred flush for trailing teardown packets:** Setting `tcpFlowToBeTerminated = true` does not immediately evict the flow from `currentFlows`. Trailing ACK packets (such as the final ACK after mutual FIN) stay attached to the flow until either:
   - `(currentTimestamp - flow.getFlowStartTime()) > flowTimeOut` (120 s), OR
   - `flow.isTcpFlowToBeTerminated() && packet.hasFlagSYN()` (new connection on same 5-tuple), OR
   - End of PCAP (`dumpLabeledCurrentFlow`, which dumps flows with `flow.packetCount() > 1`).
4. **Timeout / new-SYN direction:** When flushed and restarted, if `packet.hasFlagSYN() && !packet.hasFlagACK()`, the new flow resets direction to the new packet's `(src, dst, srcPort, dstPort)`; otherwise it inherits the prior flow's direction.

## 3. Independent `dpkt` Boundary Audit Rules (Task 10)

The independent `dpkt` verifier (`reference_features.py`) does **not** treat Extractor B as automatically correct. For each verified flow slice `[start_epoch_us, end_epoch_us]` plus lookahead window `(end_epoch_us, end_epoch_us + pad_us]` on the same unordered 5-tuple, it independently evaluates:

| `boundary_violation_type` | Condition |
|---|---|
| `premature_single_fin` | TCP flow ended with FIN observed in only one direction (`fwd_fin > 0 ^ bwd_fin > 0`), no RST, `duration <= 120 s`, AND lookahead contains the matching peer FIN/ACK teardown packet on the same 5-tuple. |
| `rst_not_terminated` | TCP flow contains an RST packet followed inside `[start_epoch_us, end_epoch_us]` by a new SYN packet (`SYN && !ACK`) belonging to a fresh connection. |
| `post_close_new_session` | TCP flow contains mutual FIN (`fwd_fin > 0 && bwd_fin > 0`) followed inside `[start_epoch_us, end_epoch_us]` by a new SYN packet (`SYN && !ACK`). |
| `timeout_exceeded` | Flow duration strictly exceeds `flow_timeout_s * 1_000_000` (120 s). |
| `None` (`boundary_ok = True`) | None of the above boundary violations detected. |

## 4. Packet Measurement & Known Residual Bugs Observed in Source Audit

Verified directly in `PacketReader.java` and `BasicFlow.java`:
- **Timestamps:** `packet.getCaptureHeader().timestampInMicros()` (UTC epoch microseconds directly from PCAP header).
- **Packet length (`fwdPktStats`, `bwdPktStats`, `flowLengthStats`):** L4 transport payload length (`tcp.getPayloadLength()` / `udp.getPayloadLength()`), NOT IP total length.
- **Header length (`fHeaderBytes`, `bHeaderBytes`, `min_seg_size_forward`):** L4 transport header length (`tcp.getHeaderLength()` = data offset × 4 including options; UDP = 8 bytes).
- **Standard deviation / variance:** Apache Commons Math `SummaryStatistics` (sample variance `ddof=1`, returning `0.0` when `N <= 1`).
- **Residual bugs present in BOTH `9d91f721` (A) and `acf4e47c` (B)** (fixed in later 2021–2023 PRs, therefore expected to surface legitimately as `both_error_agree` → `needs_review` in Task 11 rather than falsely blaming the verifier):
  1. `BasicFlow.firstPacket()` adds the first packet's payload length to `flowLengthStats` **twice** (affects `Packet Length Mean/Std/Var` and `Average Packet Size`).
  2. `BasicFlow.getDownUpRatio()` performs integer division `(double)(backward.size() / forward.size())`.
  3. `BasicFlow.addPacket()` overwrites `Init_Win_bytes_backward` on every backward packet instead of keeping the first backward TCP window.
- **Bugs fixed between A (`9d91f721`) and B (`acf4e47c`)** (expected to surface as `a_error`):
  1. Single-FIN premature termination (`TCP appendix` fragments) and ignored RST (`a7a3144`).
  2. `Fwd/Bwd PSH` & `URG` and flow TCP flag counting bugs (`a1c3466`).
  3. `Flow Active` encoding absolute epoch timestamps (`fadf94a`).
