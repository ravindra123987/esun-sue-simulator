# Packet viewer

The [viewer](https://ravindra123987.github.io/esun-sue-simulator/viz/) replays what the simulator, the emulator and the P4 switch actually did. Nothing on screen is drawn by hand: every frame, control message and state change comes from a run.

## Chapters

- **Link layer**: LLR and CBFC on the path XPU A → switch → XPU B. Bit errors on either hop, a lost NACK, backpressure moving back one hop at a time, outages LLR absorbs or gives up on.
- **Transport**: two SUE-T endpoints on the same path. Packing, operational and delivery ACKs, loads, Go-Back-N with LLR off, SUE-lite.
- **On the wire**: real frames captured in the emulator, replayed on the same picture.
- **Planes and recovery**: each plane fault with all five recovery designs side by side.
- **Inside the switch**: each test frame through the P4 switch's pipeline, as bmv2 logged it.

## Using it

A scenario page has the picture with the current caption, a player (play, step by event, scrub), and a dock with events, counters, a flow graph and an inspector. Click any block for its state, or any frame to follow it across the path. `N` / `P` step through scenarios, `H` goes home, and **Share moment** copies a link to the current scenario and time.

## Recorded and live

**Recorded** mode replays `traces.js` and is what the published page offers.

**Live** mode drives the first two chapters from a simulator on your machine, with fault injection per hop and a custom-run form:

```
python3 tools/live.py      # Python 3.11+, standard library only; --port N to change the port
```

## Where the data comes from

| Chapter | Source | Built by |
|---|---|---|
| Link layer | `sim/path.py` | `tools/make_traces.py` |
| Transport | `sim/fabric.py` with two XPUs | `tools/make_traces.py` |
| On the wire | emulator captures in `pcaps/emu/` | `tools/pcap2trace.py` |
| Planes and recovery | `sim/planes.py`, reduced to time bins | `tools/planes_trace.py` |
| Inside the switch | `docs/experiments/p4-results.json` | `tools/p4_trace.py` |

## Adding a scenario

Add an entry to `SCENARIOS` in `tools/make_traces.py` and rerun it. `tests/test_trace.py` fails if `traces.js` is out of date.
