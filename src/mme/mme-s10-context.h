/*
 * This file is part of Open5GS.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/*
 * S10 inter-MME S1 handover (TS 23.401 5.5.1.2.2): data types.
 *
 * mme-context.h includes this file and holds one member of each type:
 *   mme_context_t.s10 (mme_s10_config_t)
 *   mme_ue_t.s10      (mme_s10_ue_t)
 *   mme_sess_t.s10    (mme_s10_sess_t)
 *   mme_bearer_t.s10  (mme_s10_bearer_t)
 * Everything else of S10 is in the mme-s10-*.c files.
 */

#ifndef MME_S10_CONTEXT_H
#define MME_S10_CONTEXT_H

#include "ogs-gtp-s10.h"
#include "ogs-s1ap.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * S10 peer MME (TS 29.274 / TS 23.401 5.3.2.1, 5.3.3.1).
 * A peer is identified by its GUMMEI (PLMN + MME Group ID + MME Code)
 * and reached at the address(es) in gnode.sa_list over GTPv2-C (port 2123).
 */
typedef struct mme_s10_peer_s {
    ogs_gtp_node_t  gnode;  /* first member: its lnode links the peer list */
    ogs_plmn_id_t   plmn_id;
    uint16_t        mme_gid;
    uint8_t         mme_code;
} mme_s10_peer_t;

/* mme_context_t.s10 */
typedef struct mme_s10_config_s {
    ogs_list_t      list;   /* S10 peer MME GTPv2C List; empty => S10 disabled */
    /*
     * APNs (comma separated) whose PDN connection is re-established on
     * this MME's own PGW after an S10 relocation, e.g. "ims": the UE gets
     * a new address there and registers to the local IMS. Empty: none.
     */
    char            reanchor_apn[256];
} mme_s10_config_t;

/* mme_ue_t.paging.type: UE idle after a relocation, paged to move its
 * PDNs to the local PGW (see mme_s10_after_paging()) */
#define MME_PAGING_TYPE_S10_REANCHOR 8

/* mme_ue_t.gtp_counter[] */
#define GTP_COUNTER_CREATE_SESSION_BY_S10_HANDOVER              4
#define GTP_COUNTER_DELETE_SESSION_BY_S10_HANDOVER              5

/* ogs_gtp_xact_t actions of the S11 procedures run for S10 */
#define OGS_GTP_DELETE_IN_S10_HANDOVER          0x51
#define OGS_GTP_DELETE_INDIRECT_S10_TARGET      0x52 /* TS 23.401 step 21a */
#define OGS_GTP_DELETE_INDIRECT_S10_SOURCE      0x53 /* TS 23.401 step 20a */
#define OGS_GTP_DELETE_INDIRECT_S10_CANCEL      0x54 /* source: not completed */
#define OGS_GTP_CREATE_IN_S10_HANDOVER          0x55 /* TS 23.401 step 4 */
#define OGS_GTP_MODIFY_IN_S10_HANDOVER          0x56 /* TS 23.401 step 16 */

/*
 * mme_ue_t.s10
 *
 * Target side: the context was created from a Forward Relocation
 * Request. The request is answered only once the target eNB has
 * answered the Handover Request, so the remote transaction is kept.
 * Source side: the peer's S10 control TEID, learnt from the
 * Forward Relocation Response.
 */
#define MME_S10_NONE            0
#define MME_S10_TGT_CREATING    1   /* step 4: Create Session Request(s) out */
#define MME_S10_TGT_HO_REQUEST  2   /* step 5: Handover Request out */
#define MME_S10_TGT_FORWARDING  3   /* step 6: indirect forwarding tunnels */
#define MME_S10_TGT_PREPARED    4   /* step 7: answered, waiting for UE */
#define MME_S10_TGT_NOTIFIED    5   /* step 11: Handover Notify received */
#define MME_S10_TGT_CLEANUP     6   /* failed: sessions being removed */
#define MME_S10_SRC_REQUESTED   9   /* step 3: Forward Relocation Request out */
#define MME_S10_SRC_FORWARDING  10  /* step 8: indirect tunnels on source SGW */
#define MME_S10_SRC_PREPARED    11  /* step 9: Handover Command sent */
#define MME_S10_SRC_COMPLETING  12  /* step 14: releasing the source side */
#define MME_S10_GUARD_DURATION  ogs_time_from_sec(10)
#define MME_S10_FWD_DURATION    ogs_time_from_sec(2)
/*
 * Target cleanup (state 6): longest wait for the SGW to confirm the
 * session deletion, then for the target eNB to confirm the UE Context
 * Release. Source completion (state 12): longest wait for the source eNB
 * to confirm the UE Context Release. On expiry the context is released
 * anyway, so a lost or missing answer can no longer leave the UE
 * "in relocation".
 */
#define MME_S10_CLEANUP_DURATION ogs_time_from_sec(3)
#define MME_S10_TIMER_GUARD     1
#define MME_S10_TIMER_FWD       2
#define MME_S10_IS_SOURCE(__mME) \
    ((__mME) && (__mME)->s10.state >= MME_S10_SRC_FORWARDING && \
     (__mME)->s10.state <= MME_S10_SRC_COMPLETING)
#define MME_S10_IS_TARGET(__mME) \
    ((__mME) && (__mME)->s10.state >= MME_S10_TGT_CREATING && \
     (__mME)->s10.state <= MME_S10_TGT_CLEANUP)
typedef struct mme_s10_ue_s {
    int             state;
    ogs_pool_id_t   xact_id;        /* target: pending FRR transaction */
    uint32_t        peer_teid;      /* peer MME S10 control TEID */
    ogs_gtp_node_t  *gnode;         /* peer MME S10 node (static) */
    /*
     * Target: guard timer from the Forward Relocation Request until
     * Handover Notify. If it expires (the source eNB gave up, the target
     * eNB did not answer, the UE never arrived, a Relocation Cancel got
     * lost), the prepared resources are released.
     * Created on first use (mme_s10_timer_start()), deleted with the UE.
     */
    ogs_timer_t     *guard;
    /*
     * Target: the indirect forwarding tunnels on this SGW are deleted
     * when this timer expires after the handover completed (TS 23.401
     * step 21), so the last forwarded packets and End Markers arrive.
     */
    ogs_timer_t     *fwd;
    ogs_ip_t        peer_ip;        /* peer MME S10 control address */
    uint32_t        target_enb_id;
    bool            direct_forwarding;  /* target: DFI in the FRR */
    bool            ulr_pending;    /* target: Update Location sent */
    bool            sgw_unchanged;  /* source: peer kept our SGW (SGWCI=0) */
    bool            guti_realloc;   /* target: GUTI Reallocation sent */
    bool            reanchor_now;   /* target: UE connected after the
                                       re-anchor paging, PDNs move now */
    bool            release_sent;   /* target cleanup: UE Context Release
                                       Command sent to the target eNB */
    bool            rel_user_inactivity; /* S1 normal release being done
                                       for user inactivity (set and used
                                       within s1ap_handle_ue_context_
                                       release_action()) */
    ogs_gtp2_f_cause_t s1ap_cause;  /* target: from the FRR */
    OCTET_STRING_t  container;      /* target: Source to Target */
} mme_s10_ue_t;

/* mme_sess_t.s10 */
typedef struct mme_s10_sess_s {
    /*
     * S10 relocation map: identifiers of this session on the SOURCE side.
     * Kept only to map the fresh session to the old one; never used to
     * signal towards the source core.
     */
    struct {
        bool        relocated;
        uint32_t    pgw_s5c_teid;
        ogs_ip_t    pgw_s5c_ip;
    } src;

    /* to be re-established on the local PGW (s10_reanchor_apn) */
    bool            reanchor_pending;
    /* ESM cause for a network-initiated deactivation, 0: regular */
    uint8_t         deactivate_esm_cause;
} mme_s10_sess_t;

/* mme_bearer_t.s10 */
typedef struct mme_s10_bearer_s {
    /* S10 relocation map: this bearer's identifiers on the SOURCE side */
    struct {
        uint8_t     ebi;
        uint32_t    sgw_s1u_teid;
        ogs_ip_t    sgw_s1u_ip;
        uint32_t    pgw_s5u_teid;
        ogs_ip_t    pgw_s5u_ip;
    } src;

    /*
     * Source MME of an S10 relocation: data forwarding F-TEIDs from the
     * Forward Relocation Response (target SGW for indirect forwarding,
     * target eNB for direct). Kept apart from enb_dl/ul_*, which mean
     * "indirect tunnel to delete" to the release procedures.
     */
    struct {
        bool        indirect;   /* F-TEIDs are the target SGW's */
        uint32_t    dl_teid;
        ogs_ip_t    dl_ip;
        uint32_t    ul_teid;
        ogs_ip_t    ul_ip;
    } fwd;
} mme_s10_bearer_t;

/* Peer list (mme-s10-context.c) */
mme_s10_peer_t *mme_s10_peer_add(ogs_sockaddr_t *addr,
        const ogs_plmn_id_t *plmn_id, uint16_t mme_gid, uint8_t mme_code);
void mme_s10_peer_remove(mme_s10_peer_t *peer);
void mme_s10_peer_remove_all(void);
mme_s10_peer_t *mme_s10_peer_find_by_addr(const ogs_sockaddr_t *addr);
mme_s10_peer_t *mme_s10_peer_find_by_gummei(
        const ogs_plmn_id_t *plmn_id, uint16_t mme_gid, uint8_t mme_code);
bool mme_s10_is_enabled(void);
bool mme_gummei_is_served(
        const ogs_plmn_id_t *plmn_id, uint16_t mme_gid, uint8_t mme_code);

#ifdef __cplusplus
}
#endif

#endif /* MME_S10_CONTEXT_H */
