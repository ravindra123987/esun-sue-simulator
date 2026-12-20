# esun-sue-simulator

[![tests](https://github.com/ravindra123987/esun-sue-simulator/actions/workflows/tests.yml/badge.svg)](https://github.com/ravindra123987/esun-sue-simulator/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Ethernet scale-up networking, built to be understood: **SUE-T** (the endpoint transport), **ESUN** (the L2 framing) and the **UEC link layer** under them (LLR, CBFC, UET CRC). The protocols run in a discrete-event simulator for timing and in a Linux network-namespace emulator for real frames and failures, and are compared with the end-to-end recovery of scale-out designs ([srv6-mrc-emulator](https://github.com/segmentrouting/srv6-mrc-emulator), MetaRoCE).

> **The question it answers:** where should the retry live, at the link (LLR + CBFC) or end to end (MRC, MetaRoCE)?

**Start here:** the [packet viewer](https://ravindra123987.github.io/esun-sue-simulator/viz/) (runs in the browser, nothing to install) and the main write-up, [where should the retry live?](docs/where-should-retry-live.md)

## What is here

| Topic | What was built | Read |
|---|---|---|
| The specs, side by side | Every mechanism and field, what it replaces in RoCEv2 / MRC / MetaRoCE, and the gaps found | [docs/delta-table.md](docs/delta-table.md), [docs/findings/decisions.md](docs/findings/decisions.md) |
| Packets | Scapy layers for UFH_16, ESUN, RODL and the Unified Local SES headers, the UET CRC, a Wireshark Lua dissector, reference captures | [sue/](sue/), [wireshark/](wireshark/), [pcaps/golden/](pcaps/golden/) |
| Link layer | LLR and CBFC on one link and on a two-hop path through a switch | [docs/experiments/llr-cbfc.md](docs/experiments/llr-cbfc.md) |
| SUE-T endpoint | Queues, packing, RODL (Go-Back-N or SUE-lite), both ACK modes, ports; all-to-all and ring all-reduce on an N-XPU fabric | [docs/experiments/suet-endpoint.md](docs/experiments/suet-endpoint.md) |
| Emulator | A netns lab with a user-space switch, LLR + CBFC per port and SUE-T endpoints on real UFH_16 frames, under nine faults | [docs/experiments/emulator.md](docs/experiments/emulator.md) |
| Planes and recovery | Five recovery designs (SUE-T 1.0, SUE-T + failover, MetaRoCE-style, MRC-style, MRC + LLR) under six plane faults, a bit-error sweep and a lossy fabric with trimming | [docs/where-should-retry-live.md](docs/where-should-retry-live.md) |
| P4 switch | A v1model switch for UFH_16 and ESUN in bmv2 (forwarding, TTL, TC to queue, ECN), with a SAI mapping | [docs/p4-switch.md](docs/p4-switch.md) |
| Packet viewer | Every scenario above replayed from its trace, 27 in five chapters | [live](https://ravindra123987.github.io/esun-sue-simulator/viz/), [docs/viz/](docs/viz/) |

What comes next, ideas and open questions are in [plan.md](plan.md).

## Quick start

```
python3 -m venv .venv && .venv/bin/pip install -e '.[dev,sim]'
.venv/bin/python -m pytest                    # dissector tests need tshark; skipped otherwise
python3 tools/live.py                         # packet viewer with a live simulator at http://127.0.0.1:8765/
```

Regenerate the results:

```
.venv/bin/python tools/make_golden.py         # pcaps/golden/
.venv/bin/python tools/run_link.py            # LLR + CBFC experiments (~5 s)
.venv/bin/python tools/run_endpoint.py        # SUE-T endpoint experiments (~20 s)
.venv/bin/python tools/run_planes.py          # planes and recovery (~10 min)
.venv/bin/python tools/make_traces.py         # docs/viz/traces.js for the packet viewer
```

Look at packets:

```
tshark -X lua_script:wireshark/sue.lua -r pcaps/golden/09-ufh16-conversation.pcap
tshark -X lua_script:wireshark/sue.lua -r pcaps/emu/ber-llr-link1.pcap     # LLR, CBFC and SUE-T frames from the emulator
```

The emulator and the P4 switch need Linux and root (`tools/run_emulator.py`, `tools/run_p4.py`); [docs/experiments/emulator.md](docs/experiments/emulator.md) and [docs/p4-switch.md](docs/p4-switch.md) have the recipes.

## What the dissector shows

`wireshark/sue.lua` decodes the UEC 1.1 frames that Wireshark's built-in UET dissector (UEC 1.0.1) does not: UFH_16, RODL, the Unified Local SES headers, the ESUN header and the UET CRC. Over UFH_16 the packet sequence number is not on the wire, so the dissector recovers it from the CRC and flags gaps and retransmissions.

![tshark output for a loss-and-retransmission capture, decoded by sue.lua](docs/img/tshark-sue-lua.png)

This is unedited `tshark` 4.6.9 output for [pcaps/golden/10-ufh16-loss-and-retx.pcap](pcaps/golden/10-ufh16-loss-and-retx.pcap), rendered as an image: the packet list, then packet 5 below its Ethernet header. Packet 3 arrives with a gap of one, and packets 5 to 7 are the Go-Back-N retransmission. The same script loads in the Wireshark GUI (`wireshark -X lua_script:wireshark/sue.lua -r <capture>`); see [wireshark/README.md](wireshark/README.md).

Most of this is now in Wireshark itself: RODL and the Unified Local headers ([!28583](https://gitlab.com/wireshark/wireshark/-/merge_requests/28583)), UFH_16 with the hidden PSN ([!28622](https://gitlab.com/wireshark/wireshark/-/merge_requests/28622)) and the CC_Update credit message ([!28890](https://gitlab.com/wireshark/wireshark/-/merge_requests/28890)) were merged into Wireshark's development branch in December 2026. [wireshark/UPSTREAM.md](wireshark/UPSTREAM.md) has the status.

## Layout

```
sue/            Scapy layers (UFH_16, RODL, Unified Local SES, ESUN), UET CRC, frame builders
wireshark/      sue.lua dissector, and notes on porting it into Wireshark
pcaps/          golden/ = one reference capture per packet type; emu/ = captures from the emulator
sim/            discrete-event simulator: link (LLR, CBFC), two-hop path, SUE-T endpoint, N-XPU x P-plane fabric,
                workloads, the recovery designs and plane faults
emu/            netns emulator: link ends, user-space switch, SUE-T endpoint processes, lab, P4 switch checks
p4/             esun_switch.p4 and the compiled program bmv2 loads
tools/          experiment runners (run_*.py), trace builders for the viewer, live.py (viewer server)
tests/          layers and CRC, dissector (tshark), simulator, emulator over an in-memory wire, viewer traces
docs/           write-ups, experiment results, and viz/ (the packet viewer)
specs/          where to download each spec (the PDFs are not committed)
plan.md         what is done, what is next, ideas, open questions
```

## Packet viewer

The [viewer](https://ravindra123987.github.io/esun-sue-simulator/viz/) replays what the simulator, the emulator and the P4 switch actually did. It opens on a home page with five chapters, each scenario a card showing its key moment:

- **Link layer**: LLR and CBFC on the path XPU A → switch → XPU B. Bit errors on either hop, a lost NACK, backpressure moving back one hop at a time, outages LLR absorbs or gives up on.
- **Transport**: two SUE-T endpoints on the same path. Packing, operational and delivery ACKs, loads, Go-Back-N with LLR off, SUE-lite.
- **On the wire**: real frames captured in the emulator, replayed on the same picture.
- **Planes and recovery**: each plane fault with all five recovery designs side by side.
- **Inside the switch**: each test frame through the P4 switch's pipeline, as bmv2 logged it.

A scenario page has the picture with the current caption, a player (play, step by event, scrub), and a dock with events, counters, a flow graph and an inspector. Click any block for its state, or any frame to follow it across the path. `N` / `P` step through scenarios, `H` goes home, and **Share moment** copies a link to the current scenario and time.

**Recorded** mode replays `docs/viz/traces.js` and is what the published page offers. **Live** mode drives the first two chapters from a simulator on your machine, with fault injection per hop and a custom-run form:

```
python3 tools/live.py      # Python 3.11+, standard library only; --port N to change the port
```

To add a scenario, add an entry to `SCENARIOS` in `tools/make_traces.py` and rerun it. `tests/test_trace.py` fails if `traces.js` is out of date.

## Specs, affiliation and licence

Built from public specifications only. The PDFs are not committed; [specs/README.md](specs/README.md) lists where to download each one. The write-ups quote short passages and cite section numbers so each claim can be checked against its source.

This is an independent personal project. It is not affiliated with or endorsed by the Open Compute Project, the Ultra Ethernet Consortium, the UALink Consortium, Broadcom, AMD or any other organisation named here, and it is not a reference implementation of any specification. Where a specification leaves something open, the choice made here is listed in [docs/findings/decisions.md](docs/findings/decisions.md), and every figure names its modelling assumptions.

The code is released under the [MIT licence](LICENSE).
