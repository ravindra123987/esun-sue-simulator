# Porting sue.lua into Wireshark

How the Lua prototype maps onto a C change to `epan/dissectors/packet-uet.c` (and `packet-macctrl.c` for CBFC). Two of the three parts are merged upstream; see the status below.

## Where things stand upstream (2026-12-16)

| Part | Merge request | State |
|---|---|---|
| RODL (general format) and the Unified Local semantic headers over UDP and IP | [!28583](https://gitlab.com/wireshark/wireshark/-/merge_requests/28583) | merged 2026-12-02, in Wireshark's development branch |
| UFH_16 (EtherType 0xE790): RODL, ACK, NACK and control packets, and the CRC with the hidden PSN | [!28622](https://gitlab.com/wireshark/wireshark/-/merge_requests/28622) | merged 2026-12-11, in Wireshark's development branch |
| MAC Control extension opcode (0xFFFE) and the UE CC_Update message (credit-based flow control) | [!28890](https://gitlab.com/wireshark/wireshark/-/merge_requests/28890) | merged 2026-12-15, in Wireshark's development branch |

Background: `packet-uet.c` was merged 2025-12-18 (MR !22094), written against UEC 1.0.1. Before the work above it decoded PDS types 1-14, the standard SES headers, TSS and the UET CRC over IP, and nothing from UEC 1.1.

What changed between the Lua prototype and the C version:

- The test frames live in Wireshark's own generator, `test/captures/generators/uet/mkuet.py`, and its coverage test class, not in a separate capture.
- The Unified Local headers have their own fields (`uet.ses.lcl.*`); reusing the fields of the older formats made them multi-valued per packet.
- The hidden PSN is tracked only when `uet.validate_crc` is on, and there is no "assume this PSN" preference.
- The released Wireshark 4.6 has no UET dissector at all, so `sue.lua` is still the way to decode these frames there.

## How the Lua prototype maps to the C dissector

| Lua (`sue.lua`) | C (`packet-uet.c`) |
|---|---|
| `sue.pds.type`, `sue.pds.nh`, `sue.pds.flags.*`, `sue.pds.psn`, `sue.pds.spdcid`, `sue.pds.dpdcid`, `sue.pds.cack_psn` | the existing `uet.pds.*` fields; over UFH_16 a second definition with the same filter name where the position or width differs |
| `sue.pds.flags.cack`, reverse CACK PSN | `uet.pds.flags.cack`, `uet.pds.rev_cack_psn_lsb` |
| `sue.ses.lcl.*`, `sue.ses.rsp.*` | `uet.ses.lcl.*` and `uet.ses.lcl.rsp.*` |
| `sue.ufh.*` | `uet.ufh.*` |
| `sue.pds.rodl.expected_psn`, `sue.pds.rodl.psn_gap` | `uet.pds.expected_psn`, `uet.pds.psn_gap` |
| `sue.crc`, `sue.crc.status` | the existing `uet.crc`, `uet.crc.status` |
| PSN tracking in Lua tables keyed by {src, dst, spdcid} | a `wmem_map` in file scope with the same key; the per-frame result is stored as proto data |
| preferences `sue.assume_psn`, `sue.psn_window`, `sue.psn_before_pad` | none: the window is a constant (64) and the PSN goes after the padding |
| CC_Update | `macc.ext.oui`, `macc.ue.msg_type`, `macc.ue.s_vc_cc` in the MAC Control dissector |
| ESUN header, LLR shim, CF_Update | Lua only |

## Questions put to the maintainers

Listed in the description of !28622, because the specification can be read more than one way. The change was merged with these readings:

- Where the hidden PSN goes in the CRC input when a short frame is padded (after the padding, following Figure 3-122).
- The byte order of the appended PSN (network order).
- The size of the ACK over UFH_16 (6 bytes after the EtherType, following Figure 3-120; the example in Figure 3-123 counts 2).
- Whether the CRC covers VLAN tags (it does not).
- How far from the expected PSN to search (64).

Not proposed upstream: the ESUN header, because its EtherType is not assigned yet.
