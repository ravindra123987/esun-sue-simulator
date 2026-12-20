# Plan

**Goal:** learn Ethernet scale-up networking by building it. Make every SUE-T / ESUN / UEC link-layer field visible in captures, model the timing-critical mechanisms in a discrete-event simulator, and run the same failure scenarios already run for MRC and MetaRoCE, to answer one question:

> **Where should the retry live?** Compare hop-by-hop (LLR + CBFC, scale-up) with end-to-end (MRC trimming, MetaRoCE port pairs, scale-out), under the same faults.

Specs and how they relate are in [specs/README.md](specs/README.md).

## What carries over and what is new

| Already known (MRC / MetaRoCE / RoCEv2) | New in scale-up |
|---|---|
| Multi-plane, spraying, plane failure | Usually a **single switch hop** (SUE-T is optimized for 1 hop, up to 16K XPUs) |
| End-to-end loss detection, NACK, fast retransmit | **Hop-by-hop LLR** (replay buffer in the MAC) plus an end-to-end **RODL** backstop |
| Lossy fabric + ECN/trimming | **Lossless** fabric: PFC or **CBFC** (credit cyclic counters) |
| RDMA verbs, QPs, messages | **Load/store/atomic** transactions of at most 256 B, PGAS memory, AXI4 interface |
| IP/UDP headers, ICRC | Compact headers (**ESUN header / UFH**), **UET CRC**, packing several commands into one frame |
| RTT in tens of µs | **< 2 µs RTT** target, so timing questions must go in the simulator, not the emulator |

## Design principles

1. **Two engines, separate jobs.**
   - `sim`: a pure-Python discrete-event simulator for **timing**: LLR replay-buffer depth, CBFC credit stalls, tail latency. It runs at ns resolution.
   - `emu`: Linux netns + veth with a **user-space switch** (AF_PACKET) for **formats, captures and failure behaviour**. Never quote latency numbers from it.
2. **The switch is ours.** LLR and CBFC live in the link and switch, which SONiC-vs and kernel bridges don't implement. P4/bmv2 is only for parsing and forwarding.
3. **Follow the spec.** Every header field and state machine cites its spec section. Where the spec is unclear, the choice is written down in [docs/findings/decisions.md](docs/findings/decisions.md).
4. **Every figure states its assumptions.** Anything modelled that the specs do not fix is named on the figure and in the text beside it.
5. **Public specs only.**

## Done

| Step | Result |
|---|---|
| Read the specs and compare them with RoCEv2, MRC and MetaRoCE | [docs/delta-table.md](docs/delta-table.md) |
| Make packets visible: Scapy layers, UET CRC, Lua dissector, reference captures | [sue/](sue/), [wireshark/](wireshark/), [pcaps/golden/](pcaps/golden/) |
| Link-layer simulator: LLR + CBFC on a link and a two-hop path | [docs/experiments/llr-cbfc.md](docs/experiments/llr-cbfc.md) |
| SUE-T endpoint in the simulator, with wire efficiency against RoCEv2 | [docs/experiments/suet-endpoint.md](docs/experiments/suet-endpoint.md) |
| netns emulator with a user-space switch, checked against the simulator | [docs/experiments/emulator.md](docs/experiments/emulator.md) |
| Multi-plane fabric and the comparison of five recovery designs, in the simulator and the four-plane emulator | [docs/where-should-retry-live.md](docs/where-should-retry-live.md) |
| P4 switch in bmv2 and a SAI mapping | [docs/p4-switch.md](docs/p4-switch.md) |
| Packet viewer for all of the above | [docs/viz/](docs/viz/) |

## Next

- **UALoE and UALink.** UALoE (UALink's memory operations over ESUN Ethernet) has no public wire specification, so a model has to take the operations and ordering rules from the UALink 200G 1.0 specification, carry them over the ESUN, LLR and flow-control models here, and state each invented choice as an assumption. Native UALink can follow its specification: a flit-level simulator for an efficiency and behaviour comparison with SUE-T's Unified Local mapping.
- **Wireshark.** The C port of `sue.lua` went upstream in three parts, all merged: RODL and the Unified Local headers ([!28583](https://gitlab.com/wireshark/wireshark/-/merge_requests/28583)), UFH_16 with the hidden PSN ([!28622](https://gitlab.com/wireshark/wireshark/-/merge_requests/28622)), and the CC_Update credit message ([!28890](https://gitlab.com/wireshark/wireshark/-/merge_requests/28890)). The ESUN header waits for an assigned EtherType and stays in Lua. Status and notes: [wireshark/UPSTREAM.md](wireshark/UPSTREAM.md).

## Ideas

Things worth doing that are not started. An idea moves to *Next* when it is.

- **Multi-plane fallback for SUE-T** (2026-11-19). SUE-T 1.0 §7.5 leaves "a connection can be moved to a different port" as future work; AMD's UALoE states it as a feature (a failed link or switch falls back to another plane). There is a first design here, the *SUE-T + failover* column in [docs/where-should-retry-live.md](docs/where-should-retry-live.md): it survives every plane fault, but finishes the plane-kill run in 85 µs against 53 µs for the spray designs. What is left to make it a proposal and not just a simulator switch:
  - A failure the sender cannot see (the switch → remote XPU cable): today only timeouts find it. Could the switch or the receiver tell the sender?
  - Choosing the new port knowing the receiver's load, so two moved PDCs do not share one downlink (decision PL-2).
  - Moving back when the plane returns, with a probe (PL-5).
  - The wire rules: how the receiver accepts a PDC arriving on a new port, and what happens to the hidden PSN and the packets in flight during the move.
  - The same runs with more XPUs per plane (PL-11) and on the four-plane emulator.
- **Simulator and emulator.** A second virtual channel per link; switch pipeline latency and four traffic classes; loads, delivery ACKs and ESUN framing on the emulator's endpoints; congestion (a lossy switch with trimming) in the emulator; adaptive transport timers; a Tofino/TNA port of the P4 switch.
- **Other ways to run the emulator** (2026-12-21). Run the lab in containerlab, with each XPU and switch as a container node, in place of the hand-built namespaces; and do more of the switch in P4. To be discussed before anything is started. Known limit: a P4 pipeline cannot do LLR or CBFC ([docs/p4-switch.md](docs/p4-switch.md)).
- **Packet viewer.** A JavaScript test harness (every scenario loads, Play reaches the end, the inspector opens for every block); touch support and a phone layout for the dock; exporting the current picture as a PNG; a separate flit-level renderer for native UALink.

## Open questions

- [x] ESUN header vs UEC UFH: separate designs. ESUN keeps 48-bit MACs and adds a 4-byte EH; UFH overlays the MACs. See specs/README.md.
- [x] Over ESUN, which bytes does the UET CRC cover? **Decision D3:** from the DA, EH CoS/ECN/TTL masked. See docs/findings/decisions.md.
- [x] `psn_state` split when syn=0 (UFH_16): **D5**, {clear_psn_offset(12), rev_cack_psn_lsb(12)}. Hidden-PSN placement in the CRC: **D6**. CRC trailer byte order: **D8**, big-endian until a real test vector says otherwise.
- [x] ESUN EtherType (EH-ET) is unassigned (ESUN 1.0 §5.1). As of 2026-11-14 no public deployment, product, test tool or IETF draft uses a value. **Decision:** `ESUN_ETHERTYPE = 0x88B5` (IEEE 802 local experimental), one config value shared by the Scapy layer, Lua dissector and user-space switch. Recheck when ESUN 1.1 is released.
- [x] What follows the ESUN header? Nothing in the frame says. SUE-T §7: "When using ESUN, the presence of the UEC transport is inferred by network wide configuration." **Decision:** a second config value `ESUN_PAYLOAD = rodl` (default), so the dissector decodes EH → RODL → SES without an in-band marker.
- [ ] Do SUE-T load balancing and the ESUN flow label work together? The flow label must stay constant per PDC to keep ordering.
- [x] SUE-T §7.6 balances each *packed group* across ports, but RODL needs one path per PDC. **Endpoint experiment T5:** per-group balancing is safe only across equal-delay planes; with one plane 17 m longer, reorders become NACKs and Go-Back-N (efficiency 26 % vs 88 %). Balance across PDCs, or only across identical paths. See docs/delta-table.md open item 8.
- [x] LLR is "optional" in ESUN. What does SUE-T assume when LLR is off? **Link experiment E3:** every corrupted frame becomes an end-to-end loss for RODL Go-Back-N (or a dead PDC in SUE-lite); "lossless" at real error rates needs LLR or transport retransmission. See docs/experiments/llr-cbfc.md.
- [x] Should the user-space switch use AF_PACKET or AF_XDP? AF_PACKET. The emulator moves 410 packets/s end to end and the time is in the Python endpoints (0.46 ms to build a packet, 0.28 ms to parse and verify one), not in the socket; AF_XDP would not change that, a C data path would. See docs/experiments/emulator.md.
- [ ] Wireshark CRC over UFH_16: the PSN is not on the wire. Track the expected PSN per {src, dst, PDCID} conversation, and mark the CRC "unverified" after a gap and not "bad"?
