# S10 inter-MME S1 handover

Inter-MME S1 handover over S10 (TS 23.401 5.5.1.2.2), with SGW relocation,
indirect/direct data forwarding, Relocation Cancel, GUTI reallocation and
re-anchoring of the PDN connections on the target core's PGW once the UE
is idle.

All of the handover is in its own files. The upstream Open5GS files only
**call** it at a few places (hooks), hold one `s10` / `s1ho` member in
their contexts, and list the new files in `meson.build`. With no `mme.s10`
peer configured none of the hooks changes anything.

## Configuration (mme.yaml)

```yaml
mme:
  s10:                          # peer MMEs; S10 is off without any
    - address: 10.2.110.199     # peer MME GTPv2-C address
      plmn_id:
        mcc: 001
        mnc: 01
      mme_gid: 2                # GUMMEI of the peer
      mme_code: 2
      # port: 2123              # optional (default: GTPv2-C port)
      # family: 2               # optional
  s10_reanchor_apn: internet,ims  # optional: PDNs moved to the local PGW
                                  # when the UE is idle after a handover
```

## New files

| File | Content |
|---|---|
| `lib/gtp/ogs-gtp-s10.h` | include for the S10 GTPv2-C library part |
| `lib/gtp/v2/s10-message.c/h` | S10 messages (types 128..141), IE instances, `ogs_gtp2_s10_parse_msg()` / `ogs_gtp2_s10_build_msg()`, transaction stage |
| `lib/gtp/v2/s10-types.c/h` | MM Context, Complete Request Message, GUTI, F-Container, F-Cause, Target Identification |
| `src/mme/mme-s10-context.c/h` | data types, `mme.s10` config, peer list, S10 timers, UE life cycle |
| `src/mme/mme-s10-sm.c` | `MME_EVENT_S10_MESSAGE` / `MME_EVENT_S10_TIMER` |
| `src/mme/mme-s10-path.c/h` | S10 senders, S10 GTP timeouts, S10 receive demux, S11 requests with S10 contents |
| `src/mme/mme-s10-handler.c/h` | the S10 procedures (source and target MME) |
| `src/mme/mme-s10-build.c/h` | S10 message builders; S10 copies of the Create Session Request, Handover Request and GUTI Reallocation Command builders |
| `src/mme/mme-s10-mm-context.c/h` | MM Context / PDN Connections conversion |
| `src/mme/mme-s10-hook.c/h` | the S10 side of every hook below |
| `src/sgwc/s1ho-context.h`, `s1ho-handler.c/h` | SGW-C: S1 handover with SGW relocation (S5 path switch after Handover Notify) and the PFCP bearer list fix |
| `tests/unit/gtp-s10-test.c` | S10 message / IE unit tests |

## Hooks in upstream files

Each is one call; `true` means "S10 case, handled".

| Upstream file | Hook |
|---|---|
| `lib/gtp/xact.c` | `ogs_gtp2_s10_xact_get_stage()` in the `default:` of the GTPv2 stage switch |
| `src/mme/mme-context.h` | `#include "mme-s10-context.h"`; members `s10` in `mme_context_t`, `mme_ue_t`, `mme_sess_t`, `mme_bearer_t` |
| `src/mme/mme-context.c` | `mme_s10_context_init/final()`, `mme_s10_parse_config()`, `mme_s10_ue_remove()`, `mme_s10_on_new_s1_context()` |
| `src/mme/mme-event.h` | `MME_EVENT_S10_MESSAGE`, `MME_EVENT_S10_TIMER` |
| `src/mme/mme-sm.c` | `mme_s10_handle_event()`, `mme_s10_send_echo_requests()`, `mme_s10_on_dedicated_bearer_removed()`, `mme_s10_handle_ula_after_relocation()` |
| `src/mme/mme-gtp-path.c` | `mme_s10_gtp_recv_event()`, `mme_s10_gtp_open()`, `mme_s10_gtp_timeout()` |
| `src/mme/s1ap-handler.c` | UE Context Release Request / normal release, Handover Required, Handover Request Ack, Handover Failure, Handover Cancel, eNB Status Transfer, Handover Notify |
| `src/mme/mme-s11-handler.c` | Create Session fail/done, Modify Bearer done, Delete Session done, Create/Delete Indirect Data Forwarding Tunnel Response |
| `src/mme/mme-s11-build.c` | `mme_s10_delete_session_scope_only()` (Scope Indication for relocated sessions) |
| `src/mme/mme-path.c` | `mme_s10_release_on_detach()`, `mme_s10_after_paging()` |
| `src/mme/emm-sm.c` | `mme_s10_handle_emm_message()` (GUTI Reallocation Complete) |
| `src/mme/nas-path.c` | `mme_s10_deactivate_esm_cause()` (ESM cause #39 for re-anchoring) |
| `src/mme/sgsap-handler.c` | `mme_s10_sgsap_detach_ack_idle()` |
| `src/sgwc/context.h` | `#include "s1ho-context.h"`; members `s1ho`, `s1ho_s5_pending`, `to_modify_xact_id` |
| `src/sgwc/context.c`, `pfcp-path.c`, `s11-handler.c` | `sgwc_bearer_link/unlink_to_modify()`, `sgwc_s1ho_ul_pdr_remove_gtpu_header()` |
| `src/sgwc/sxa-handler.c`, `s5c-handler.c` | `sgwc_s1ho_handle_session_establishment()`, `sgwc_s1ho_send_s5_modify_bearer_requests()`, `sgwc_s1ho_handle_s5_modify_bearer_response()` |
| `meson.build` (lib/gtp, mme, sgwc, tests/unit), `tests/unit/abts-main.c` | the new files / test suite |
