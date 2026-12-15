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

/* SGW-C S1 handover with SGW relocation: see s1ho-handler.h */

#include "gtp-path.h"
#include "pfcp-path.h"
#include "s1ho-handler.h"

/*****************************************************************************
 * PFCP bearer_to_modify_list
 *****************************************************************************/

static bool bearer_in_list(ogs_list_t *list, sgwc_bearer_t *bearer)
{
    sgwc_bearer_t *b = NULL;
    int guard = 0;

    ogs_list_for_each_entry(list, b, to_modify_node) {
        if (b == bearer)
            return true;
        if (++guard > OGS_MAX_NUM_OF_BEARER * 64)
            break;
    }
    return false;
}

/*
 * Link a bearer into a PFCP transaction's bearer_to_modify_list, first
 * unlinking it from a transaction that still holds it. Several Session
 * Modifications can be pending for the same session at once (handovers,
 * Modify Bearer, indirect tunnels, Create Session Response): sharing one
 * list node between two lists corrupted them and hung the SGW-C.
 */
void sgwc_bearer_link_to_modify(sgwc_bearer_t *bearer, ogs_pfcp_xact_t *xact)
{
    ogs_pfcp_xact_t *old = NULL;

    ogs_assert(bearer);
    ogs_assert(xact);

    if (bearer->to_modify_xact_id != OGS_INVALID_POOL_ID) {
        old = ogs_pfcp_xact_find_by_id(bearer->to_modify_xact_id);
        if (old == xact && bearer_in_list(&xact->bearer_to_modify_list, bearer))
            return;     /* already linked here */
        if (old && bearer_in_list(&old->bearer_to_modify_list, bearer)) {
            ogs_warn("Bearer[EBI=%d] still in a pending PFCP modification: "
                    "moved to the new one", bearer->ebi);
            ogs_list_remove(&old->bearer_to_modify_list,
                    &bearer->to_modify_node);
        }
    }
    ogs_list_add(&xact->bearer_to_modify_list, &bearer->to_modify_node);
    bearer->to_modify_xact_id = xact->id;
}

/* The bearer goes away: unlink it from a pending transaction's list */
void sgwc_bearer_unlink_to_modify(sgwc_bearer_t *bearer)
{
    ogs_pfcp_xact_t *old = NULL;

    ogs_assert(bearer);

    if (bearer->to_modify_xact_id == OGS_INVALID_POOL_ID)
        return;
    old = ogs_pfcp_xact_find_by_id(bearer->to_modify_xact_id);
    if (old && bearer_in_list(&old->bearer_to_modify_list, bearer))
        ogs_list_remove(&old->bearer_to_modify_list, &bearer->to_modify_node);
    bearer->to_modify_xact_id = OGS_INVALID_POOL_ID;
}

/*****************************************************************************
 * s11-handler.c
 *****************************************************************************/

/*
 * sgwc_s11_handle_create_session_request(), the PGW-S5U F-TEID is given.
 *
 * The PGW-U is known already (SGW relocation: S1 handover, X2 path switch,
 * TAU), so no S5 Create Session Response follows to complete the UL PDR:
 * strip the S1-U GTP-U header before re-encapsulating towards the PGW,
 * as sgwc_s5c_handle_create_session_response() does otherwise.
 */
void sgwc_s1ho_ul_pdr_remove_gtpu_header(sgwc_tunnel_t *ul_tunnel)
{
    ogs_assert(ul_tunnel);

    if (ul_tunnel->pdr) {
        ul_tunnel->pdr->outer_header_removal_len = 1;
        ul_tunnel->pdr->outer_header_removal.description =
            OGS_PFCP_OUTER_HEADER_REMOVAL_GTPU_UDP_IP;
    }
}

/*****************************************************************************
 * sxa-handler.c
 *****************************************************************************/

/*
 * sgwc_sxa_handle_session_establishment_response(), before the S5 Create
 * Session Request. Returns true if the session is an S1 handover one and
 * the MME has been answered.
 */
bool sgwc_s1ho_handle_session_establishment(sgwc_sess_t *sess,
        ogs_gtp_xact_t *s11_xact,
        ogs_gtp2_create_session_request_t *create_session_request,
        ogs_gtp2_indication_t *indication, ogs_gtp2_f_teid_t *pgw_s5c_teid)
{
    ogs_assert(sess);
    ogs_assert(create_session_request);
    ogs_assert(pgw_s5c_teid);

    /*
     * S1 handover with SGW relocation, TS 23.401 5.5.1.2.2 step 4:
     * the MME relocates an existing PDN connection (the PGW S5/S8-C
     * F-TEID carries the PGW's TEID and the bearers their PGW S5/S8-U
     * F-TEID) without Operation Indication. The PGW is not contacted
     * now: the S5 path is switched by the Modify Bearer Request that
     * follows the Handover Notify (step 16). Answer the MME directly.
     */
    if (!(indication && indication->operation_indication) &&
        pgw_s5c_teid->teid != 0 &&
        create_session_request->bearer_contexts_to_be_created[0].presence &&
        create_session_request->bearer_contexts_to_be_created[0].
            s5_s8_u_sgw_f_teid.presence) {

        sess->pgw_s5c_teid = be32toh(pgw_s5c_teid->teid);
        sess->s1ho_s5_pending = true;

        ogs_info("    S1 handover with SGW relocation: PGW_S5C_TEID[0x%x], "
                "S5 left untouched until Modify Bearer",
                sess->pgw_s5c_teid);

        ogs_assert(OGS_OK ==
            sgwc_gtp_send_create_session_response(sess, s11_xact));
        return true;
    }

    return false;
}

/* S5 Modify Bearer Request (step 16a) not answered by the PGW */
static void s1ho_timeout(ogs_gtp_xact_t *xact, void *data)
{
    sgwc_sess_t *sess = NULL;
    ogs_pool_id_t sess_id = OGS_INVALID_POOL_ID;
    sgwc_ue_t *sgwc_ue = NULL;
    uint8_t type = 0;

    ogs_assert(xact);
    type = xact->seq[0].type;

    ogs_assert(data);
    sess_id = OGS_POINTER_TO_UINT(data);
    ogs_assert(sess_id >= OGS_MIN_POOL_ID && sess_id <= OGS_MAX_POOL_ID);

    sess = sgwc_sess_find_by_id(sess_id);
    if (!sess) {
        ogs_error("Session has already been removed [%d]", type);
        return;
    }

    sgwc_ue = sgwc_ue_find_by_id(sess->sgwc_ue_id);
    ogs_assert(sgwc_ue);

    ogs_error("GTP Timeout : IMSI[%s] Message-Type[%d]",
            sgwc_ue->imsi_bcd, type);
}

/*
 * S1 handover with SGW relocation, TS 23.401 5.5.1.2.2 step 16a: the MME's
 * Modify Bearer Request (after Handover Notify) has updated the eNB side;
 * now switch the S5 path of every relocated session to this SGW. The
 * Modify Bearer Response goes to the MME once the PGW answered them all
 * (sgwc_s5c_handle_modify_bearer_response()).
 * Returns the number of S5 requests sent.
 */
int sgwc_s1ho_send_s5_modify_bearer_requests(
        sgwc_ue_t *sgwc_ue, ogs_gtp_xact_t *s11_xact)
{
    int rv, n = 0;
    sgwc_sess_t *sess = NULL;

    ogs_list_for_each(&sgwc_ue->sess_list, sess) {
        int i, len;
        ogs_gtp2_message_t send_message;
        ogs_gtp2_modify_bearer_request_t *req =
            &send_message.modify_bearer_request;
        ogs_gtp2_f_teid_t sgw_s5c_teid;
        ogs_gtp2_f_teid_t sgw_s5u_teid[OGS_BEARER_PER_UE];
        int sgw_s5u_len[OGS_BEARER_PER_UE];
        sgwc_bearer_t *bearer = NULL;
        ogs_pkbuf_t *pkbuf = NULL;
        ogs_gtp_xact_t *s5c_xact = NULL;

        if (!sess->s1ho_s5_pending)
            continue;
        if (!sess->gnode) {
            ogs_error("    S1HO: no PGW node for session");
            continue;
        }

        memset(&send_message, 0, sizeof(ogs_gtp2_message_t));
        send_message.h.type = OGS_GTP2_MODIFY_BEARER_REQUEST_TYPE;
        send_message.h.teid = sess->pgw_s5c_teid;

        /* Sender F-TEID: this SGW's S5-C */
        memset(&sgw_s5c_teid, 0, sizeof(ogs_gtp2_f_teid_t));
        sgw_s5c_teid.interface_type = OGS_GTP2_F_TEID_S5_S8_SGW_GTP_C;
        sgw_s5c_teid.teid = htobe32(sess->sgw_s5c_teid);
        rv = ogs_gtp2_sockaddr_to_f_teid(
                ogs_gtp_self()->gtpc_addr, ogs_gtp_self()->gtpc_addr6,
                &sgw_s5c_teid, &len);
        if (rv != OGS_OK) {
            ogs_error("    S1HO: no GTP-C address");
            continue;
        }
        req->sender_f_teid_for_control_plane.presence = 1;
        req->sender_f_teid_for_control_plane.data = &sgw_s5c_teid;
        req->sender_f_teid_for_control_plane.len = len;

        /* Per bearer: this SGW's S5-U F-TEID (same IE as path switch) */
        i = 0;
        ogs_list_for_each(&sess->bearer_list, bearer) {
            sgwc_tunnel_t *dl_tunnel = sgwc_dl_tunnel_in_bearer(bearer);

            if (i >= OGS_BEARER_PER_UE)
                break;
            if (!dl_tunnel ||
                (!dl_tunnel->local_addr && !dl_tunnel->local_addr6))
                continue;

            memset(&sgw_s5u_teid[i], 0, sizeof(ogs_gtp2_f_teid_t));
            sgw_s5u_teid[i].teid = htobe32(dl_tunnel->local_teid);
            sgw_s5u_teid[i].interface_type = dl_tunnel->interface_type;
            rv = ogs_gtp2_sockaddr_to_f_teid(
                    dl_tunnel->local_addr, dl_tunnel->local_addr6,
                    &sgw_s5u_teid[i], &sgw_s5u_len[i]);
            if (rv != OGS_OK)
                continue;

            req->bearer_contexts_to_be_modified[i].presence = 1;
            req->bearer_contexts_to_be_modified[i].eps_bearer_id.presence = 1;
            req->bearer_contexts_to_be_modified[i].eps_bearer_id.u8 =
                bearer->ebi;
            req->bearer_contexts_to_be_modified[i].s4_u_sgsn_f_teid.presence =
                1;
            req->bearer_contexts_to_be_modified[i].s4_u_sgsn_f_teid.data =
                &sgw_s5u_teid[i];
            req->bearer_contexts_to_be_modified[i].s4_u_sgsn_f_teid.len =
                sgw_s5u_len[i];
            i++;
        }

        pkbuf = ogs_gtp2_build_msg(&send_message);
        if (!pkbuf) {
            ogs_error("ogs_gtp2_build_msg() failed");
            continue;
        }

        s5c_xact = ogs_gtp_xact_local_create(
                sess->gnode, &send_message.h, pkbuf, s1ho_timeout,
                OGS_UINT_TO_POINTER(sess->id));
        if (!s5c_xact) {
            ogs_error("ogs_gtp_xact_local_create() failed");
            continue;
        }
        s5c_xact->local_teid = sess->sgw_s5c_teid;
        s5c_xact->modify_action = OGS_GTP_MODIFY_IN_S1_HANDOVER_SGW_RELOCATION;
        /*
         * Several S5 requests answer one S11 request: the S11 transaction
         * is kept on the UE (ogs_gtp_xact_associate() is one-to-one).
         */

        rv = ogs_gtp_xact_commit(s5c_xact);
        ogs_expect(rv == OGS_OK);

        ogs_info("    S1HO: Modify Bearer Request to PGW (S5 path switch) "
                "SGW_S5C_TEID[0x%x] PGW_S5C_TEID[0x%x] bearers[%d]",
                sess->sgw_s5c_teid, sess->pgw_s5c_teid, i);
        n++;
    }

    sgwc_ue->s1ho.s5_outstanding = n;
    sgwc_ue->s1ho.s5_cause = OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
    sgwc_ue->s1ho.s11_xact_id = n ? s11_xact->id : OGS_INVALID_POOL_ID;
    return n;
}

/*****************************************************************************
 * s5c-handler.c
 *****************************************************************************/

/*
 * sgwc_s5c_handle_modify_bearer_response(), once the S5 transaction is
 * committed. Returns true for an S1 handover path switch answer (step 16a).
 */
bool sgwc_s1ho_handle_s5_modify_bearer_response(sgwc_sess_t *sess,
        ogs_gtp_xact_t *s5c_xact, ogs_gtp2_modify_bearer_response_t *rsp)
{
    int rv;
    uint8_t session_cause = OGS_GTP2_CAUSE_UNDEFINED_VALUE;
    sgwc_ue_t *sgwc_ue = NULL;
    ogs_gtp_xact_t *s11_xact = NULL;
    ogs_pkbuf_t *pkbuf = NULL;

    ogs_assert(s5c_xact);
    ogs_assert(rsp);

    if (s5c_xact->modify_action != OGS_GTP_MODIFY_IN_S1_HANDOVER_SGW_RELOCATION)
        return false;

    /* S1HO path switch: the S11 transaction is kept on the UE */
    if (sess) {
        sgwc_ue = sgwc_ue_find_by_id(sess->sgwc_ue_id);
        if (sgwc_ue)
            s11_xact = ogs_gtp_xact_find_by_id(sgwc_ue->s1ho.s11_xact_id);
    }

    if (!s11_xact) {
        ogs_error("No S11 Transaction (assoc_xact_id=%u)",
                s5c_xact->assoc_xact_id);
        if (sgwc_ue) {
            if (sess)
                sess->s1ho_s5_pending = false;
            if (sgwc_ue->s1ho.s5_outstanding > 0)
                sgwc_ue->s1ho.s5_outstanding--;
        }
        return true;
    }

    if (rsp->cause.presence && rsp->cause.data) {
        ogs_gtp2_cause_t *cause = rsp->cause.data;
        ogs_assert(cause);
        session_cause = cause->value;
    }

    /*
     * S1 handover with SGW relocation (step 16a): one answer per relocated
     * session; the MME gets one Modify Bearer Response after the last.
     */
    {
        ogs_gtp2_message_t send_message;
        ogs_gtp2_cause_t cause;

        if (sess) {
            sess->s1ho_s5_pending = false;
            sgwc_ue = sgwc_ue_find_by_id(sess->sgwc_ue_id);
        }
        if (!sgwc_ue) {
            ogs_error("S1HO: Modify Bearer Response without UE context");
            ogs_gtp_send_error_message(s11_xact, 0,
                    OGS_GTP2_MODIFY_BEARER_RESPONSE_TYPE,
                    OGS_GTP2_CAUSE_CONTEXT_NOT_FOUND);
            return true;
        }

        if (session_cause != OGS_GTP2_CAUSE_REQUEST_ACCEPTED) {
            ogs_error("S1HO: PGW refused the S5 path switch [Cause:%d]",
                    session_cause);
            sgwc_ue->s1ho.s5_cause = session_cause ? session_cause :
                OGS_GTP2_CAUSE_SYSTEM_FAILURE;
        } else {
            ogs_info("    S1HO: S5 path switched SGW_S5C_TEID[0x%x] "
                    "PGW_S5C_TEID[0x%x]",
                    sess->sgw_s5c_teid, sess->pgw_s5c_teid);
        }

        if (--sgwc_ue->s1ho.s5_outstanding > 0)
            return true;

        memset(&send_message, 0, sizeof(ogs_gtp2_message_t));
        memset(&cause, 0, sizeof(cause));
        cause.value = sgwc_ue->s1ho.s5_cause;
        send_message.modify_bearer_response.cause.presence = 1;
        send_message.modify_bearer_response.cause.data = &cause;
        send_message.modify_bearer_response.cause.len = sizeof(cause);
        send_message.h.type = OGS_GTP2_MODIFY_BEARER_RESPONSE_TYPE;
        send_message.h.teid = sgwc_ue->mme_s11_teid;

        pkbuf = ogs_gtp2_build_msg(&send_message);
        if (!pkbuf) {
            ogs_error("ogs_gtp2_build_msg() failed");
            return true;
        }
        rv = ogs_gtp_xact_update_tx(s11_xact, &send_message.h, pkbuf);
        if (rv != OGS_OK) {
            ogs_error("ogs_gtp_xact_update_tx() failed");
            return true;
        }
        sgwc_ue->s1ho.s11_xact_id = OGS_INVALID_POOL_ID;
        rv = ogs_gtp_xact_commit(s11_xact);
        ogs_expect(rv == OGS_OK);
        return true;
    }
}
