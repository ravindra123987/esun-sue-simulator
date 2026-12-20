# esun-sue-simulator

[![tests](https://github.com/ravindra123987/esun-sue-simulator/actions/workflows/tests.yml/badge.svg)](https://github.com/ravindra123987/esun-sue-simulator/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A simulator and an emulator for **Ethernet scale-up networking**: the protocols that connect AI accelerators (XPUs) to each other inside a rack.

It implements SUE-T, ESUN and the Ultra Ethernet link layer from their public specifications, runs them, breaks them with faults, and shows every packet. It was built to answer one question:

> When a packet is lost, who should send it again: the **link** it was lost on, or the **two endpoints**?

[![The packet viewer: scenarios grouped in five chapters](docs/img/packet-viewer.png)](https://ravindra123987.github.io/esun-sue-simulator/viz/)

**[Open the packet viewer](https://ravindra123987.github.io/esun-sue-simulator/viz/)**. It runs in the browser with nothing to install, and replays 27 scenarios step by step.

## What it found

- **Bit errors and short outages belong to the link.** Link-level retry repairs them in one link round trip and the transport never notices. The same transport without it was 4x slower under bit errors (171 µs against 40 µs).
- **Anything that persists belongs to a transport that can change path.** A dead cable or a dead plane cannot be repaired by the link. SUE-T 1.0 as specified pins a connection to one port and cannot leave it. Designs that spread traffic over all planes recovered from every fault and lost nothing.
- **The two interact through one timer.** With link retry on, the transport must wait longer than the link's worst-case repair before it resends, so a fault the link cannot fix costs at least that long.

The full argument, with the runs behind each number, is in [where should the retry live?](docs/where-should-retry-live.md)

## The protocols

| Name | Where it runs | Job |
|---|---|---|
| **SUE-T** | in each XPU | The transport. Packs small memory operations (256-byte loads and stores) into packets and delivers them reliably and in order. Its reliability protocol is called RODL. |
| **ESUN**, **UFH_16** | frame headers | Compact Ethernet framing. UFH_16 reuses the 12 MAC-address bytes for 16-bit addresses and transport fields. |
| **LLR** | each end of every cable | Link-level retry. Keeps a copy of each frame and sends it again if the neighbour reports it corrupted. |
| **CBFC** | each end of every cable | Credit-based flow control. A sender may only send what the neighbour's buffer has room for, so nothing is dropped for lack of space. |
| **UET CRC** | end to end | A checksum over the packet. Over UFH_16 it also hides the packet number, which is not sent. |

## How it works

The same components are built twice, as a simulator and as an emulator.

```mermaid
flowchart LR
  subgraph A["XPU A"]
    W["workload"] --> T1["SUE-T endpoint"] --> P1["port: LLR + CBFC"]
  end
  subgraph S["switch"]
    P2["port: LLR + CBFC"] --> F["forward by destination"] --> P3["port: LLR + CBFC"]
  end
  subgraph B["XPU B"]
    P4["port: LLR + CBFC"] --> T2["SUE-T endpoint"]
  end
  P1 -- cable --> P2
  P3 -- cable --> P4
```

Each cable has its own LLR and CBFC, independent of the next cable. SUE-T sits above them and works end to end.

### The simulator (`sim/`)

One Python program, and no network at all.

- A frame is a small object with a size. No bytes are sent anywhere.
- Time is a number, in nanoseconds. The program keeps a sorted list of future events and jumps from one to the next.
- To "send" a frame, a port works out when its last bit would arrive at 800 Gb/s over 3 m of cable, and schedules the arrival for that time.
- The protocol logic is real code and really runs. Only the cable and the clock are calculated.

This is how it can report timing in nanoseconds, which no real Python program could measure. It is used for every latency, throughput and recovery-time result.

### The emulator (`emu/`)

Real processes exchanging real frames on Linux.

- Each XPU and each switch is its own process, in its own network namespace, joined by virtual Ethernet cables (veth pairs).
- The kernel only carries frames. LLR, CBFC and SUE-T all run in the Python processes, which read and write raw Ethernet frames.
- On a real link the LLR sequence number and the ACK, NACK and credit messages travel outside the frame. Here each one gets a small extra header, so `tcpdump` and Wireshark can show them.
- Faults are real: an interface is taken down, or bits are flipped before a frame is sent.

It proves that the byte formats are right and that separate programs recover from real faults. It says nothing about timing, because Python is far slower than a network card.

| | Simulator | Emulator |
|---|---|---|
| A frame is | an object with a size | real bytes on a veth |
| Time is | calculated, in nanoseconds | the real clock, in milliseconds |
| Answers | how fast | does it work |
| Runs on | anywhere | Linux, as root |

The emulator's switch can also be replaced by a **P4 program** running in bmv2 ([docs/p4-switch.md](docs/p4-switch.md)).

## Try it

The fastest way in is the [packet viewer](https://ravindra123987.github.io/esun-sue-simulator/viz/). To run things yourself:

```
python3 -m venv .venv && .venv/bin/pip install -e '.[dev,sim]'
.venv/bin/python -m pytest                    # dissector tests need tshark; skipped otherwise
python3 tools/live.py                         # packet viewer driven by a live simulator, http://127.0.0.1:8765/
```

Run the experiments again:

```
.venv/bin/python tools/run_link.py            # LLR + CBFC on one link (~5 s)
.venv/bin/python tools/run_endpoint.py        # SUE-T endpoint (~20 s)
.venv/bin/python tools/run_planes.py          # five recovery designs under plane faults (~10 min)
```

Look at packets:

```
tshark -X lua_script:wireshark/sue.lua -r pcaps/golden/09-ufh16-conversation.pcap
tshark -X lua_script:wireshark/sue.lua -r pcaps/emu/ber-llr-link1.pcap     # captured in the emulator
```

The emulator and the P4 switch need Linux and root. Their recipes are in [docs/experiments/emulator.md](docs/experiments/emulator.md) and [docs/p4-switch.md](docs/p4-switch.md).

## Experiments

| Question | Write-up |
|---|---|
| How do these specs differ from RoCEv2, MRC and MetaRoCE, field by field? | [docs/delta-table.md](docs/delta-table.md) |
| How deep must the replay buffer be, how many credits does a link need, and what happens with LLR off? | [docs/experiments/llr-cbfc.md](docs/experiments/llr-cbfc.md) |
| How efficient is SUE-T on the wire, and how do packing and the two ACK modes behave under load? | [docs/experiments/suet-endpoint.md](docs/experiments/suet-endpoint.md) |
| Do real frames and real processes survive nine faults? | [docs/experiments/emulator.md](docs/experiments/emulator.md) |
| Where should the retry live? Five recovery designs, six plane faults, a bit-error sweep, a lossy fabric | [docs/where-should-retry-live.md](docs/where-should-retry-live.md) |
| Can a P4 pipeline forward these frames and keep the checksum valid? | [docs/p4-switch.md](docs/p4-switch.md) |

Every figure names its modelling assumptions. Where a specification leaves something open, the choice made here is listed in [docs/findings/decisions.md](docs/findings/decisions.md).

## Wireshark dissector

`wireshark/sue.lua` decodes these frames in Wireshark and tshark, including the packet number that UFH_16 leaves out of the frame: the dissector recovers it from the checksum and flags gaps and retransmissions.

![tshark output for a loss-and-retransmission capture, decoded by sue.lua](docs/img/tshark-sue-lua.png)

This is unedited `tshark` 4.6.9 output for [pcaps/golden/10-ufh16-loss-and-retx.pcap](pcaps/golden/10-ufh16-loss-and-retx.pcap), rendered as an image. Packet 3 arrives with a gap of one, and packets 5 to 7 are the retransmission.

Most of the dissector has since been ported to C and merged into Wireshark itself, in three changes: [!28583](https://gitlab.com/wireshark/wireshark/-/merge_requests/28583), [!28622](https://gitlab.com/wireshark/wireshark/-/merge_requests/28622) and [!28890](https://gitlab.com/wireshark/wireshark/-/merge_requests/28890). [wireshark/UPSTREAM.md](wireshark/UPSTREAM.md) says what is upstream and what stays in the Lua script.

## Repository layout

```
sue/            packet formats: Scapy layers, the UET CRC, frame builders
sim/            the simulator: link, switch, SUE-T endpoint, multi-plane fabric, workloads, recovery designs
emu/            the emulator: link end, switch and endpoint processes, the lab that builds the namespaces
p4/             the P4 switch and its compiled program
wireshark/      the Lua dissector
pcaps/          golden/ = one reference capture per packet type; emu/ = captures from the emulator
tools/          experiment runners, trace builders for the viewer, the live viewer server
tests/          packet formats, dissector, simulator, emulator, viewer traces
docs/           write-ups, results, and viz/ (the packet viewer)
specs/          where to download each specification (the PDFs are not committed)
```

The packet viewer has its own notes in [docs/viz/README.md](docs/viz/README.md). What comes next is in [plan.md](plan.md).

## Scope and limits

- This is a learning project, not a reference implementation and not a product.
- The simulator's numbers depend on its model: 800 Gb/s links, 3 m cables, and the timer values stated in each write-up.
- The emulator's timing is not meaningful, and the extra header it puts on each frame is its own invention. A real network card would show none of it.
- The emulator's endpoints do stores over UFH_16 with operational ACKs. Loads, delivery ACKs and ESUN framing are not in them; the simulator and the packet formats cover those.

## Specifications, affiliation and licence

Built from public specifications only: UEC 1.1, OCP SUE-T 1.0 and OCP ESUN 1.0. The PDFs are not committed; [specs/README.md](specs/README.md) lists where to download each one. The write-ups cite section numbers so each claim can be checked against its source.

This is an independent personal project. It is not affiliated with or endorsed by the Open Compute Project, the Ultra Ethernet Consortium, the UALink Consortium, Broadcom, AMD or any other organisation named here.

The code is released under the [MIT licence](LICENSE).
