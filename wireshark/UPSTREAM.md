# Porting sue.lua into Wireshark

How the Lua prototype maps onto a C change to `epan/dissectors/packet-uet.c` (and `packet-macctrl.c` for CBFC). The first part is merged upstream and the second is under review; see the status below.

## Where things stand upstream (2026-12-02)

| Part | Merge request | State |
|---|---|---|
| RODL (general format) and the Unified Local semantic headers over UDP and IP | [!28583](https://gitlab.com/wireshark/wireshark/-/merge_requests/28583) | merged 2026-12-02, in Wireshark's development branch |
| UFH_16 (EtherType 0xE790): RODL, ACK, NACK and control packets, and the CRC with the hidden PSN | [!28622](https://gitlab.com/wireshark/wireshark/-/merge_requests/28622) | draft, under review |
| CBFC CC_Update in the MAC control dissector | not started | |

Background: `packet-uet.c` was merged 2025-12-18 (MR !22094), written against UEC 1.0.1. Before the work above it decoded PDS types 1-14, the standard SES headers, TSS and the UET CRC over IP, and nothing from UEC 1.1.

What changed between the Lua prototype and the C version:

- The test frames live in Wireshark's own generator, `test/captures/generators/uet/mkuet.py`, and its coverage test class, not in a separate capture.
- The Unified Local headers have their own fields (`uet.ses.lcl.*`); reusing the fields of the older formats made them multi-valued per packet.
- The hidden PSN is tracked only when `uet.validate_crc` is on, and there is no "assume this PSN" preference.
- The released Wireshark 4.6 has no UET dissector at all, so `sue.lua` is still the way to decode these frames there.

## Design choices for the C port

| Topic | Lua prototype | C port |
|---|---|---|
| UFH hook | `ethertype` 0xE790; UFH bits re-read from `eth.dst` / `eth.src` field ranges | `dissector_add_uint("ethertype", ETHERTYPE_UET, uet_ufh_handle)`; read DA/SA via `tvb_get_ds_tvb(tvb)` at `tvb_raw_offset(tvb) - 14` (same technique the IP CRC already uses). Check `pinfo->dl_dst` is AT_ETHER first. Add `ETHERTYPE_UET` to `etypes.h` |
| UFH recognition | byte 0: v=0, SLAP AAI (z=y=0), x=1; w=1 → UFH_16 | Same; w=0 (UFH_32) → expert "not decoded" until implemented |
| Address columns | `cols.src/dst = "ufh:0001"` | `set_address(&pinfo->src, AT_STRINGZ, ...)` or a small UFH address type, so conversations/endpoints work |
| PDS type 15 | `sue.pds.type` table | add `UET_PDS_TYPE_RODL_REQ 15` to the existing value_strings; dispatch to `dissect_pds_rodl()` (general) and `dissect_pds_rodl_ufh16()` |
| RODL flags | separate masked fields | new `hf_uet_pds_flags_cack`, `hf_uet_pds_flags_rsvd_rodl`; reuse `hf_uet_pds_flags_retx/ar/syn` |
| SES LCL | `sue.ses.lcl.*` | new `dissect_ses_req_lcl()` / `dissect_ses_rsp_lcl()` on `next_hdr` 0x07 / 0x08, reusing `hf_uet_ses_opcode`, `..._ver`, `..._dc`, `..._ie`, `..._jobid`, `..._return_code`; new hf for ac, mm, rle, ehl, address (FT_UINT64 mask 0x0FFFFFFFFFFFFFFF), address_offset (FT_INT32), generated target address |
| CRC over UFH_16 | mask byte 7, append PSN after padding (RODL only) | `crc32c_calculate_no_swap()` over the ds tvb from the UFH start, a zeroed copy of byte 7, then the 4 PSN bytes; `proto_tree_add_checksum(..., ENC_BIG_ENDIAN, ...)` |
| Hidden PSN | Lua tables keyed by {src, dst, spdcid}; per-frame result cached | `wmem_map` in file scope keyed by {UFH src, UFH dst, spdcid}; per-frame result via `p_add_proto_data(wmem_file_scope(), ...)` so revisits are stable; reset in a `register_init_routine` |
| PSN resync | try ±window from the expected PSN on mismatch; register reuse makes it cheap | same (save the CRC register before the PSN bytes); preference `uet.rodl_psn_window`; expert infos in the `PI_SEQUENCE` group |
| Unknown PSN | status "Unverified" + preference `assume_psn` | `PROTO_CHECKSUM_NOT_PRESENT`-style unverified status; keep the preference |
| ESUN | Lua only, EtherType preference | **not upstream** until IEEE assigns EH-ET (Wireshark won't register a made-up EtherType); could be offered as a decode-as later |
| CBFC CC_Update | decoded in Lua (inside the emulator's 0x88B6 link-layer shim) | `packet-macctrl.c`: opcode 0xFFFE (extension), CID FA-7A-CB, msg type 1/2, 16 × 20-bit S_VC_CC |

## Field names

The Lua names are the C names with `sue.` for `uet.`, so the port is mechanical:

| Lua | C (existing → reuse, new → add) |
|---|---|
| `sue.pds.type`, `sue.pds.nh`, `sue.pds.flags.retx/ar/syn`, `sue.pds.psn`, `sue.pds.spdcid`, `sue.pds.dpdcid`, `sue.pds.psn_offset`, `sue.pds.clear_psn_offset`, `sue.pds.ack_psn`, `sue.pds.cack_psn` | existing `uet.pds.*` |
| `sue.ses.opcode`, `sue.ses.ver`, `sue.ses.dc`, `sue.ses.ie`, `sue.ses.jobid`, `sue.ses.return_code` | existing `uet.ses.*` (check value_strings for LCL opcodes) |
| `sue.crc`, `sue.crc.status` | existing `uet.crc`, `uet.crc.status` |
| `sue.ufh.*`, `sue.pds.rodl.*`, `sue.pds.flags.cack`, `sue.pds.pdc_info`, `sue.ses.lcl.*`, `sue.ses.rsp.*`, `sue.pds.rodl.expected_psn`, `sue.pds.rodl.psn_gap` | new |

## Questions put to the maintainers

Listed in the description of !28622, because the specification can be read more than one way:

- Where the hidden PSN goes in the CRC input when a short frame is padded (after the padding, following Figure 3-122).
- The byte order of the appended PSN (network order).
- The size of the ACK over UFH_16 (6 bytes after the EtherType, following Figure 3-120; the example in Figure 3-123 counts 2).
- Whether the CRC covers VLAN tags (it does not).
- How far from the expected PSN to search (64).

Not proposed upstream: the ESUN header, because its EtherType is not assigned yet.
