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
 * S10 inter-MME handover: GTPv2-C path.
 *
 * S10 shares the MME's GTPv2-C socket with S11. Messages from a configured
 * peer MME become MME_EVENT_S10_MESSAGE (mme_s10_gtp_recv_event()). The
 * S10 requests are sent from here with their own timeout handler, as are
 * the S11 requests that need S10 contents (Create Session Request of the
 * target, step 4) or S10 handling (Delete Indirect Data Forwarding Tunnel
 * without an S1 context).
 */

#include "mme-context.h"
#include "mme-event.h"
#include "mme-path.h"
#include "s1ap-path.h"
#include "nas-path.h"
#include "nas-security.h"
#include "mme-gtp-path.h"
#include "mme-s10-build.h"
#include "mme-s10-handler.h"
#include "mme-s10-path.h"
#include "mme-s10-hook.h"

/* Hook: _gtpv1v2_c_recv_cb(), GTPv2: an S10 event if the sender is a peer */
mme_event_t *mme_s10_gtp_recv_event(const ogs_sockaddr_t *from)
{
    mme_s10_peer_t *s10_peer = NULL;
    mme_event_t *e = NULL;

    ogs_assert(from);

    /*
     * S10 shares the GTPv2-C socket with S11. A message from a
     * configured peer MME goes to the S10 handler; everything else
     * follows the usual S11 path, and unknown senders are dropped.
     */
    s10_peer = mme_s10_peer_find_by_addr(from);
    if (!s10_peer)
        return NULL;

    e = mme_event_new(MME_EVENT_S10_MESSAGE);
    ogs_assert(e);
    e->gnode = &s10_peer->gnode;
    return e;
}

/* Hook: mme_gtp_open() */
void mme_s10_gtp_open(void)
{
    int rv;
    mme_s10_peer_t *s10_peer = NULL;

    ogs_list_for_each(&mme_self()->s10.list, s10_peer) {
        rv = ogs_gtp_connect(
                ogs_gtp_self()->gtpc_sock, ogs_gtp_self()->gtpc_sock6,
                &s10_peer->gnode);
        ogs_assert(rv == OGS_OK);
    }
}

/*
 * Hook: timeout() of mme-gtp-path.c, after the UE is found, and the
 * timeout handler of the requests sent from here.
 * Returns true if the timeout belongs to an S10 procedure and was handled.
 */
bool mme_s10_gtp_timeout(ogs_gtp_xact_t *xact,
        mme_ue_t *mme_ue, enb_ue_t *enb_ue, uint8_t type)
{
    ogs_assert(xact);
    ogs_assert(mme_ue);

    /*
     * Target side of an S10 relocation: the generic handling below would
     * release the sessions towards the PGW, which still serves the UE
     * through the source side.
     */
    if (type == OGS_GTP2_DELETE_INDIRECT_DATA_FORWARDING_TUNNEL_REQUEST_TYPE &&
        (xact->delete_indirect_action == OGS_GTP_DELETE_INDIRECT_S10_TARGET ||
         xact->delete_indirect_action == OGS_GTP_DELETE_INDIRECT_S10_SOURCE ||
         xact->delete_indirect_action == OGS_GTP_DELETE_INDIRECT_S10_CANCEL)) {
        ogs_error("GTP Timeout : IMSI[%s] Delete Indirect Data Forwarding "
                "Tunnel (S10)", mme_ue->imsi_bcd);
        /* the source goes on with its session deletion anyway */
        if (xact->delete_indirect_action == OGS_GTP_DELETE_INDIRECT_S10_SOURCE)
            mme_s10_source_delete_sessions(mme_ue);
        return true;
    }

    if (type == OGS_GTP2_RELOCATION_CANCEL_REQUEST_TYPE) {
        /* The target releases on its own by its guard timer */
        ogs_error("GTP Timeout : IMSI[%s] Relocation Cancel Request not "
                "acknowledged", mme_ue->imsi_bcd);
        return true;
    }

    if (type == OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE) {
        /* The UE is served here anyway; the source cleans up on its own */
        ogs_error("GTP Timeout : IMSI[%s] Forward Relocation Complete "
                "Notification not acknowledged", mme_ue->imsi_bcd);
        return true;
    }

    if (type == OGS_GTP2_FORWARD_ACCESS_CONTEXT_NOTIFICATION_TYPE) {
        /* The handover goes on; the target eNB lacks the PDCP status */
        ogs_error("GTP Timeout : IMSI[%s] Forward Access Context "
                "Notification not acknowledged", mme_ue->imsi_bcd);
        return true;
    }

    if (mme_ue->s10.state == MME_S10_SRC_FORWARDING &&
        type == OGS_GTP2_CREATE_INDIRECT_DATA_FORWARDING_TUNNEL_REQUEST_TYPE) {
        ogs_error("GTP Timeout : IMSI[%s] Message-Type[%d] (S10 source)",
                mme_ue->imsi_bcd, type);
        mme_ue->s10.state = MME_S10_NONE;
        if (enb_ue) {
            int r = s1ap_send_handover_preparation_failure(enb_ue,
                    S1AP_Cause_PR_radioNetwork,
                    S1AP_CauseRadioNetwork_ho_failure_in_target_EPC_eNB_or_target_system);
            ogs_expect(r == OGS_OK);
        }
        return true;
    }

    if ((mme_ue->s10.state == MME_S10_TGT_CREATING &&
         type == OGS_GTP2_CREATE_SESSION_REQUEST_TYPE) ||
        (mme_ue->s10.state == MME_S10_TGT_FORWARDING &&
         type ==
            OGS_GTP2_CREATE_INDIRECT_DATA_FORWARDING_TUNNEL_REQUEST_TYPE) ||
        (mme_ue->s10.state == MME_S10_TGT_CLEANUP &&
         type == OGS_GTP2_DELETE_SESSION_REQUEST_TYPE)) {
        ogs_error("GTP Timeout : IMSI[%s] Message-Type[%d] (S10 relocation)",
                mme_ue->imsi_bcd, type);
        if (type == OGS_GTP2_DELETE_SESSION_REQUEST_TYPE)
            mme_s10_target_cleanup_done(mme_ue);
        else
            mme_s10_target_fail(mme_ue, OGS_GTP2_CAUSE_RELOCATION_FAILURE,
                    "no response from the target SGW");
        return true;
    }


    return false;
}

static void s10_timeout(ogs_gtp_xact_t *xact, void *data)
{
    int r;
    mme_ue_t *mme_ue = NULL;
    ogs_pool_id_t mme_ue_id = OGS_INVALID_POOL_ID;
    enb_ue_t *enb_ue = NULL;
    mme_sess_t *sess = NULL;
    ogs_pool_id_t sess_id = OGS_INVALID_POOL_ID;
    uint8_t type = 0;

    ogs_assert(xact);
    type = xact->seq[0].type;

    switch (type) {
    case OGS_GTP2_CREATE_SESSION_REQUEST_TYPE:
        sess_id = OGS_POINTER_TO_UINT(data);
        ogs_assert(sess_id >= OGS_MIN_POOL_ID && sess_id <= OGS_MAX_POOL_ID);
        sess = mme_sess_find_by_id(sess_id);
        if (!sess) {
            ogs_error("Session[%d] has already been removed [%d]",
                    sess_id, type);
            return;
        }
        mme_ue = mme_ue_find_by_id(sess->mme_ue_id);
        if (!mme_ue) {
            ogs_error("Session id[%d] and MME ue [%d] has been removed [%d]",
                    sess->mme_ue_id, mme_ue_id, type);
            return;
        }
        break;
    case OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE:
    case OGS_GTP2_FORWARD_ACCESS_CONTEXT_NOTIFICATION_TYPE:
    case OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE:
    case OGS_GTP2_RELOCATION_CANCEL_REQUEST_TYPE:
    case OGS_GTP2_DELETE_INDIRECT_DATA_FORWARDING_TUNNEL_REQUEST_TYPE:
        mme_ue_id = OGS_POINTER_TO_UINT(data);
        ogs_assert(mme_ue_id >= OGS_MIN_POOL_ID &&
                mme_ue_id <= OGS_MAX_POOL_ID);
        mme_ue = mme_ue_find_by_id(mme_ue_id);
        if (!mme_ue) {
            ogs_error("MME-UE[%d] has already been removed [%d]",
                    mme_ue_id, type);
            return;
        }
        break;
    default:
        ogs_fatal("Invalid type [%d]", type);
        ogs_assert_if_reached();
        break;
    }

    ogs_assert(mme_ue);
    enb_ue = enb_ue_find_by_id(mme_ue->enb_ue_id);

    if (mme_s10_gtp_timeout(xact, mme_ue, enb_ue, type))
        return;

    switch (type) {
    case OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE:
        /*
         * The target MME did not answer. The UE is still served here, so
         * only fail the handover preparation towards the source eNB.
         * Do not release the UE context.
         */
        if (mme_ue->s10.state == MME_S10_SRC_REQUESTED)
            mme_ue->s10.state = MME_S10_NONE;
        if (enb_ue) {
            r = s1ap_send_handover_preparation_failure(enb_ue,
                    S1AP_Cause_PR_radioNetwork,
                    S1AP_CauseRadioNetwork_ho_failure_in_target_EPC_eNB_or_target_system);
            ogs_expect(r == OGS_OK);
            ogs_assert(r != OGS_ERROR);
        } else
            ogs_warn("No S1 Context");
        break;
    default:
        if (enb_ue)
            mme_send_delete_session_or_mme_ue_context_release(enb_ue, mme_ue);
        else
            ogs_error("No S1 Context");
        break;
    }

    ogs_error("GTP Timeout : IMSI[%s] Message-Type[%d]",
            mme_ue->imsi_bcd, type);
}

/*
 * Send one Echo Request to every configured S10 peer MME. The peer's Echo
 * Response (logged in the S10 dispatch) shows that the path, the source
 * address/port match and the S10 demux work in both directions.
 */
void mme_s10_send_echo_requests(void)
{
    char buf[OGS_ADDRSTRLEN];
    mme_s10_peer_t *peer = NULL;

    ogs_list_for_each(&mme_self()->s10.list, peer) {
        if (mme_gummei_is_served(
                    &peer->plmn_id, peer->mme_gid, peer->mme_code))
            ogs_warn("S10 peer GUMMEI[PLMN:%06x,GID:%d,CODE:%d] equals a "
                    "GUMMEI served by this MME: a GUTI from that peer "
                    "cannot be told apart from a local one",
                    ogs_plmn_id_hexdump(&peer->plmn_id),
                    peer->mme_gid, peer->mme_code);

        ogs_info("S10 sending Echo Request to peer MME[%s]",
                OGS_ADDR(peer->gnode.sa_list, buf));
        ogs_gtp2_send_echo_request(&peer->gnode, 0, 0);
    }
}

int mme_gtp_send_forward_relocation_request(
        enb_ue_t *source_ue, mme_ue_t *mme_ue, mme_s10_peer_t *peer,
        ogs_gtp2_target_identification_t *target,
        ogs_gtp2_f_cause_t *s1ap_cause,
        const uint8_t *container, uint16_t container_len)
{
    int rv;
    ogs_gtp2_header_t h;
    ogs_pkbuf_t *pkbuf = NULL;
    ogs_gtp_xact_t *xact = NULL;
    sgw_ue_t *sgw_ue = NULL;

    ogs_assert(source_ue);
    ogs_assert(mme_ue);
    ogs_assert(peer);

    sgw_ue = sgw_ue_find_by_id(mme_ue->sgw_ue_id);
    if (!sgw_ue) {
        ogs_error("No SGW-UE context");
        return OGS_ERROR;
    }

    /* TEID is 0: the peer has no control-plane TEID for this UE yet */
    memset(&h, 0, sizeof(ogs_gtp2_header_t));
    h.type = OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE;
    h.teid = 0;

    pkbuf = mme_s10_build_forward_relocation_request(
            h.type, mme_ue, sgw_ue, target, s1ap_cause,
            container, container_len);
    if (!pkbuf) {
        ogs_error("mme_s10_build_forward_relocation_request() failed");
        return OGS_ERROR;
    }

    xact = ogs_gtp_xact_local_create(
            &peer->gnode, &h, pkbuf, s10_timeout,
            OGS_UINT_TO_POINTER(mme_ue->id));
    if (!xact) {
        ogs_error("ogs_gtp_xact_local_create() failed");
        return OGS_ERROR;
    }
    xact->local_teid = mme_ue->mme_s11_teid;
    xact->enb_ue_id = source_ue->id;

    rv = ogs_gtp_xact_commit(xact);
    ogs_expect(rv == OGS_OK);

    return rv;
}

/* Source MME: Relocation Cancel Request to the target MME */
int mme_gtp_send_relocation_cancel_request(mme_ue_t *mme_ue)
{
    int rv;
    ogs_gtp2_header_t h;
    ogs_pkbuf_t *pkbuf = NULL;
    ogs_gtp_xact_t *xact = NULL;

    ogs_assert(mme_ue);

    if (!mme_ue->s10.gnode) {
        ogs_error("[%s] No S10 peer for this UE", mme_ue->imsi_bcd);
        return OGS_ERROR;
    }

    memset(&h, 0, sizeof(ogs_gtp2_header_t));
    h.type = OGS_GTP2_RELOCATION_CANCEL_REQUEST_TYPE;
    h.teid = mme_ue->s10.peer_teid;     /* 0 before the response: by IMSI */

    pkbuf = mme_s10_build_relocation_cancel_request(h.type, mme_ue);
    if (!pkbuf) {
        ogs_error("mme_s10_build_relocation_cancel_request() failed");
        return OGS_ERROR;
    }

    xact = ogs_gtp_xact_local_create(mme_ue->s10.gnode, &h, pkbuf, s10_timeout,
            OGS_UINT_TO_POINTER(mme_ue->id));
    if (!xact) {
        ogs_error("ogs_gtp_xact_local_create() failed");
        return OGS_ERROR;
    }
    xact->local_teid = mme_ue->mme_s11_teid;

    rv = ogs_gtp_xact_commit(xact);
    ogs_expect(rv == OGS_OK);

    return rv;
}

/* Target MME: Forward Relocation Complete Notification to the source MME */
int mme_gtp_send_forward_relocation_complete_notification(
        enb_ue_t *target_ue, mme_ue_t *mme_ue)
{
    int rv;
    ogs_gtp2_header_t h;
    ogs_pkbuf_t *pkbuf = NULL;
    ogs_gtp_xact_t *xact = NULL;

    ogs_assert(mme_ue);

    if (!mme_ue->s10.gnode || !mme_ue->s10.peer_teid) {
        ogs_error("[%s] No S10 peer for this UE", mme_ue->imsi_bcd);
        return OGS_ERROR;
    }

    memset(&h, 0, sizeof(ogs_gtp2_header_t));
    h.type = OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE;
    h.teid = mme_ue->s10.peer_teid;

    pkbuf = mme_s10_build_forward_relocation_complete_notification(h.type);
    if (!pkbuf) {
        ogs_error("mme_s10_build_forward_relocation_complete_notification() "
                "failed");
        return OGS_ERROR;
    }

    xact = ogs_gtp_xact_local_create(mme_ue->s10.gnode, &h, pkbuf, s10_timeout,
            OGS_UINT_TO_POINTER(mme_ue->id));
    if (!xact) {
        ogs_error("ogs_gtp_xact_local_create() failed");
        return OGS_ERROR;
    }
    xact->local_teid = mme_ue->mme_s11_teid;
    if (target_ue)
        xact->enb_ue_id = target_ue->id;

    rv = ogs_gtp_xact_commit(xact);
    ogs_expect(rv == OGS_OK);

    return rv;
}

/* Source MME: Forward Access Context Notification to the target MME */
int mme_gtp_send_forward_access_context_notification(
        enb_ue_t *source_ue, mme_ue_t *mme_ue,
        const uint8_t *container, int container_len)
{
    int rv;
    ogs_gtp2_header_t h;
    ogs_pkbuf_t *pkbuf = NULL;
    ogs_gtp_xact_t *xact = NULL;

    ogs_assert(source_ue);
    ogs_assert(mme_ue);

    if (!mme_ue->s10.gnode || !mme_ue->s10.peer_teid) {
        ogs_error("[%s] No S10 peer for this UE", mme_ue->imsi_bcd);
        return OGS_ERROR;
    }

    memset(&h, 0, sizeof(ogs_gtp2_header_t));
    h.type = OGS_GTP2_FORWARD_ACCESS_CONTEXT_NOTIFICATION_TYPE;
    h.teid = mme_ue->s10.peer_teid;

    pkbuf = mme_s10_build_forward_access_context_notification(
            h.type, container, container_len);
    if (!pkbuf) {
        ogs_error("mme_s10_build_forward_access_context_notification() "
                "failed");
        return OGS_ERROR;
    }

    xact = ogs_gtp_xact_local_create(mme_ue->s10.gnode, &h, pkbuf, s10_timeout,
            OGS_UINT_TO_POINTER(mme_ue->id));
    if (!xact) {
        ogs_error("ogs_gtp_xact_local_create() failed");
        return OGS_ERROR;
    }
    xact->local_teid = mme_ue->mme_s11_teid;
    xact->enb_ue_id = source_ue->id;

    rv = ogs_gtp_xact_commit(xact);
    ogs_expect(rv == OGS_OK);

    return rv;
}


/*
 * Target MME, step 4: Create Session Request to the target SGW for a
 * relocated PDN connection (mme_s10_build_create_session_request()).
 * As mme_gtp_send_create_session_request(), with the S10 contents.
 */
int mme_s10_send_create_session_request(enb_ue_t *enb_ue, mme_sess_t *sess)
{
    int rv;
    ogs_gtp2_header_t h;
    ogs_pkbuf_t *pkbuf = NULL;
    ogs_gtp_xact_t *xact = NULL;
    mme_ue_t *mme_ue = NULL;
    sgw_ue_t *sgw_ue = NULL;

    mme_ue = mme_ue_find_by_id(sess->mme_ue_id);
    ogs_assert(mme_ue);
    sgw_ue = sgw_ue_find_by_id(mme_ue->sgw_ue_id);
    ogs_assert(sgw_ue);

    memset(&h, 0, sizeof(ogs_gtp2_header_t));
    h.type = OGS_GTP2_CREATE_SESSION_REQUEST_TYPE;
    h.teid = sgw_ue->sgw_s11_teid;

    pkbuf = mme_s10_build_create_session_request(h.type, sess);
    if (!pkbuf) {
        ogs_error("mme_s10_build_create_session_request() failed");
        return OGS_ERROR;
    }

    xact = ogs_gtp_xact_local_create(
            sgw_ue->gnode, &h, pkbuf, s10_timeout,
            OGS_UINT_TO_POINTER(sess->id));
    if (!xact) {
        ogs_error("ogs_gtp_xact_local_create() failed");
        return OGS_ERROR;
    }
    xact->create_action = OGS_GTP_CREATE_IN_S10_HANDOVER;
    xact->local_teid = mme_ue->gn.mme_gn_teid;
    if (enb_ue)
        xact->enb_ue_id = enb_ue->id;
    else
        xact->enb_ue_id = OGS_INVALID_POOL_ID;

    rv = ogs_gtp_xact_commit(xact);
    ogs_expect(rv == OGS_OK);

    return rv;
}

/*
 * Delete Indirect Data Forwarding Tunnel Request for an S10 relocation
 * (OGS_GTP_DELETE_INDIRECT_S10_*). As
 * mme_gtp_send_delete_indirect_data_forwarding_tunnel_request(), but the
 * S1 context (enb_ue) may be gone already.
 */
int mme_s10_send_delete_indirect_data_forwarding_tunnel_request(
        enb_ue_t *enb_ue, mme_ue_t *mme_ue, int action)
{
    int rv;
    ogs_gtp2_header_t h;
    ogs_pkbuf_t *pkbuf = NULL;
    ogs_gtp_xact_t *xact = NULL;
    sgw_ue_t *sgw_ue = NULL;

    ogs_assert(action);
    ogs_assert(mme_ue);
    sgw_ue = sgw_ue_find_by_id(mme_ue->sgw_ue_id);
    ogs_assert(sgw_ue);

    memset(&h, 0, sizeof(ogs_gtp2_header_t));
    h.type = OGS_GTP2_DELETE_INDIRECT_DATA_FORWARDING_TUNNEL_REQUEST_TYPE;
    h.teid = sgw_ue->sgw_s11_teid;

    pkbuf = ogs_pkbuf_alloc(NULL, OGS_TLV_MAX_HEADROOM);
    if (!pkbuf) {
        ogs_error("ogs_pkbuf_alloc() failed");
        return OGS_ERROR;
    }
    ogs_pkbuf_reserve(pkbuf, OGS_TLV_MAX_HEADROOM);

    xact = ogs_gtp_xact_local_create(
            sgw_ue->gnode, &h, pkbuf, s10_timeout,
            OGS_UINT_TO_POINTER(mme_ue->id));
    if (!xact) {
        ogs_error("ogs_gtp_xact_local_create() failed");
        return OGS_ERROR;
    }
    xact->delete_indirect_action = action;
    xact->local_teid = mme_ue->gn.mme_gn_teid;
    if (enb_ue)
        xact->enb_ue_id = enb_ue->id;

    rv = ogs_gtp_xact_commit(xact);
    ogs_expect(rv == OGS_OK);

    return rv;
}

/* Target MME: GUTI Reallocation Command (TS 24.301 5.4.1) */
int mme_s10_send_guti_reallocation_command(mme_ue_t *mme_ue)
{
    int rv;
    enb_ue_t *enb_ue = NULL;
    ogs_pkbuf_t *emmbuf = NULL;

    ogs_assert(mme_ue);
    enb_ue = enb_ue_find_by_id(mme_ue->enb_ue_id);
    if (!enb_ue) {
        ogs_error("[%s] S1 context has already been removed",
                mme_ue->imsi_bcd);
        return OGS_NOTFOUND;
    }

    emmbuf = mme_s10_build_guti_reallocation_command(mme_ue);
    if (!emmbuf) {
        ogs_error("mme_s10_build_guti_reallocation_command() failed");
        return OGS_ERROR;
    }

    rv = nas_eps_send_to_downlink_nas_transport(enb_ue, emmbuf);
    ogs_expect(rv == OGS_OK);
    return rv;
}
