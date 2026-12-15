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
 * S10 inter-MME handover: the S10 side of the hooks in the upstream MME
 * handlers (declared in mme-s10-hook.h). Each function says where it is
 * called from. They return true when the case was an S10 one and has been
 * handled; the caller then stops its own processing.
 */

#include "mme-context.h"
#include "mme-path.h"
#include "mme-sm.h"
#include "s1ap-path.h"
#include "mme-gtp-path.h"
#include "mme-s10-handler.h"
#include "mme-s10-path.h"
#include "mme-s10-hook.h"

/*****************************************************************************
 * s1ap-handler.c
 *****************************************************************************/

/* s1ap_handle_ue_context_release_request(), before the release starts */
bool mme_s10_handle_ue_context_release_request(
        enb_ue_t *enb_ue, S1AP_Cause_t *Cause)
{
    ogs_assert(enb_ue);
    ogs_assert(Cause);

    {
        /*
         * The target eNB gives up the UE it prepared for an S10 relocation
         * (e.g. radio connection with UE lost: the UE never completed the
         * access): the relocation is cancelled. Release it now rather than
         * waiting for the guard timer.
         */
        mme_ue_t *s10_mme_ue = mme_ue_find_by_id(enb_ue->mme_ue_id);
        if (s10_mme_ue && s10_mme_ue->enb_ue_id == enb_ue->id &&
            s10_mme_ue->s10.state >= MME_S10_TGT_HO_REQUEST &&
            s10_mme_ue->s10.state <= MME_S10_TGT_PREPARED) {
            ogs_warn("[%s] Target eNB released the UE prepared for S10 "
                    "relocation [Cause:%d/%d]: relocation cancelled",
                    s10_mme_ue->imsi_bcd, Cause->present,
                    (int)Cause->choice.radioNetwork);
            mme_s10_target_fail(s10_mme_ue,
                    OGS_GTP2_CAUSE_RELOCATION_FAILURE,
                    "target eNB released the prepared UE");
            return true;
        }
    }


    return false;
}

/*
 * s1ap_handle_ue_context_release_action(), S1AP_UE_CTX_REL_S1_REMOVE_AND_UNLINK
 * (S1 normal release): before enb_ue_remove(), keep the release cause for
 * mme_s10_on_s1_normal_release() just after it.
 */
void mme_s10_before_s1_normal_release(enb_ue_t *enb_ue, mme_ue_t *mme_ue)
{
    ogs_assert(enb_ue);

    if (!mme_ue)
        return;

    /* eNB asked for the release because nothing was sent for its
     * inactivity timer: the UE is idle in this cell and answers paging */
    mme_ue->s10.rel_user_inactivity =
        enb_ue->relcause.group == S1AP_Cause_PR_radioNetwork &&
        enb_ue->relcause.cause ==
            S1AP_CauseRadioNetwork_user_inactivity;
}

/* Same place, after enb_ue_remove() */
void mme_s10_on_s1_normal_release(mme_ue_t *mme_ue)
{
    bool user_inactivity = false;

    if (!mme_ue)
        return;

    user_inactivity = mme_ue->s10.rel_user_inactivity;
    mme_ue->s10.rel_user_inactivity = false;

    /* Source side of a completed S10 relocation: sessions go now */
    if (mme_ue->s10.state == MME_S10_SRC_COMPLETING)
        mme_s10_source_release_sessions(mme_ue);
    /* Target side: UE idle now, PDNs may move to this core's PGW */
    else
        mme_s10_reanchor_on_idle(mme_ue, user_inactivity);
}

/*
 * Handover to a target eNB that is not served by this MME: relocate the UE
 * to a peer MME over S10 (TS 23.401 5.5.1.2.2, steps 2 and 3).
 *
 * STEP 1: only forwards the request to the peer MME. The peer is the first
 * entry of mme.s10 in the configuration. Selecting among several peers from
 * the target TAI is not implemented yet.
 */
static void handover_required_s10(enb_ue_t *source_ue,
                mme_ue_t *mme_ue, S1AP_Cause_t *Cause, S1AP_TargetID_t *TargetID,
                S1AP_Source_ToTarget_TransparentContainer_t *Container,
                uint32_t target_enb_id)
{
    int r;
    char buf[OGS_ADDRSTRLEN];
    mme_s10_peer_t *peer = NULL;
    S1AP_TargeteNB_ID_t *targeteNB_ID = NULL;
    S1AP_Global_ENB_ID_t *Global_ENB_ID = NULL;
    S1AP_TAI_t *selected_TAI = NULL;
    ogs_plmn_id_t plmn_id;
    ogs_gtp2_target_identification_t target;
    ogs_gtp2_f_cause_t f_cause;

    ogs_assert(source_ue);
    ogs_assert(mme_ue);
    ogs_assert(Cause);
    ogs_assert(TargetID);
    ogs_assert(Container);

    peer = ogs_list_first(&mme_self()->s10.list);
    ogs_assert(peer);
    if (ogs_list_count(&mme_self()->s10.list) > 1)
        ogs_warn("Multiple S10 peers configured; using the first one");

    targeteNB_ID = TargetID->choice.targeteNB_ID;
    ogs_assert(targeteNB_ID);
    Global_ENB_ID = targeteNB_ID->global_ENB_ID;
    selected_TAI = targeteNB_ID->selected_TAI;
    if (!Global_ENB_ID || !Global_ENB_ID->eNB_ID || !selected_TAI) {
        ogs_error("Target eNB-ID without Global eNB-ID or TAI");
        goto failure;
    }

    memset(&target, 0, sizeof(target));
    switch (Global_ENB_ID->eNB_ID->present) {
    case S1AP_ENB_ID_PR_macroENB_ID:
        target.target_type = OGS_GTP2_TARGET_TYPE_MACRO_ENODEB_ID;
        break;
    case S1AP_ENB_ID_PR_homeENB_ID:
        target.target_type = OGS_GTP2_TARGET_TYPE_HOME_ENODEB_ID;
        break;
    default:
        ogs_error("Unsupported target eNB-ID type[%d]",
                Global_ENB_ID->eNB_ID->present);
        goto failure;
    }

    if (Global_ENB_ID->pLMNidentity.size != sizeof(plmn_id) ||
        selected_TAI->tAC.size != 2) {
        ogs_error("Invalid target PLMN[%d] or TAC[%d] size",
                (int)Global_ENB_ID->pLMNidentity.size,
                (int)selected_TAI->tAC.size);
        goto failure;
    }
    memcpy(&plmn_id, Global_ENB_ID->pLMNidentity.buf, sizeof(plmn_id));
    ogs_nas_from_plmn_id(&target.nas_plmn_id, &plmn_id);
    target.enodeb_id = target_enb_id;
    target.tac = (selected_TAI->tAC.buf[0] << 8) | selected_TAI->tAC.buf[1];

    memset(&f_cause, 0, sizeof(f_cause));
    switch (Cause->present) {
    case S1AP_Cause_PR_radioNetwork:
        f_cause.cause_type = OGS_GTP2_F_CAUSE_TYPE_RADIO_NETWORK_LAYER;
        f_cause.value = Cause->choice.radioNetwork;
        break;
    case S1AP_Cause_PR_transport:
        f_cause.cause_type = OGS_GTP2_F_CAUSE_TYPE_TRANSPORT_LAYER;
        f_cause.value = Cause->choice.transport;
        break;
    case S1AP_Cause_PR_nas:
        f_cause.cause_type = OGS_GTP2_F_CAUSE_TYPE_NAS;
        f_cause.value = Cause->choice.nas;
        break;
    case S1AP_Cause_PR_protocol:
        f_cause.cause_type = OGS_GTP2_F_CAUSE_TYPE_PROTOCOL;
        f_cause.value = Cause->choice.protocol;
        break;
    default:
        f_cause.cause_type = OGS_GTP2_F_CAUSE_TYPE_MISCELLANEOUS;
        f_cause.value = Cause->choice.misc;
        break;
    }

    ogs_info("Handover required : target eNB-id[0x%x] is not served by "
            "this MME, forwarding to S10 peer MME[%s]",
            target_enb_id, OGS_ADDR(peer->gnode.sa_list, buf));

    r = mme_gtp_send_forward_relocation_request(source_ue, mme_ue, peer,
            &target, &f_cause, Container->buf, Container->size);
    if (r != OGS_OK) {
        ogs_error("mme_gtp_send_forward_relocation_request() failed");
        goto failure;
    }
    /* Waiting for the Forward Relocation Response (cancellable) */
    mme_ue->s10.state = MME_S10_SRC_REQUESTED;
    mme_ue->s10.gnode = &peer->gnode;
    mme_ue->s10.peer_teid = 0;
    /*
     * Source guard: if the UE has not arrived on the target (Forward
     * Relocation Complete Notification) in this time, the relocation is
     * cancelled and the UE stays on this MME (mme_s10_source_abort()).
     */
    mme_s10_timer_start(mme_ue, MME_S10_TIMER_GUARD, MME_S10_GUARD_DURATION);
    return;

failure:
    r = s1ap_send_handover_preparation_failure(source_ue,
            S1AP_Cause_PR_radioNetwork,
            S1AP_CauseRadioNetwork_ho_failure_in_target_EPC_eNB_or_target_system);
    ogs_expect(r == OGS_OK);
    ogs_assert(r != OGS_ERROR);
}


/*
 * s1ap_handle_handover_required_intralte(), after the target eNB lookup
 * (target_enb is NULL if no eNB of this MME has target_enb_id).
 *
 * Target eNB of another MME: the handover goes over S10 (returns true).
 * Target eNB of this MME: returns false and the intra-MME handover goes on,
 * unless an unfinished S10 relocation of the UE must refuse it.
 */
bool mme_s10_handle_handover_required(enb_ue_t *source_ue,
        mme_enb_t *target_enb, uint32_t target_enb_id,
        S1AP_Cause_t *Cause, S1AP_TargetID_t *TargetID,
        S1AP_Source_ToTarget_TransparentContainer_t *Container)
{
    int r;
    mme_ue_t *mme_ue = NULL;

    ogs_assert(source_ue);

    if (!mme_s10_is_enabled())
        return false;

    mme_ue = mme_ue_find_by_id(source_ue->mme_ue_id);
    if (!mme_ue) {
        if (target_enb)
            return false;
        ogs_error("No UE(mme-ue) context");
        return true;
    }

    /* Same checks, in the same order, as the intra-MME handover */
    if (!SECURITY_CONTEXT_IS_VALID(mme_ue)) {
        if (target_enb)
            return false;
        ogs_error("No Security Context");
        r = s1ap_send_handover_preparation_failure(source_ue,
                S1AP_Cause_PR_nas, S1AP_CauseNas_authentication_failure);
        ogs_expect(r == OGS_OK);
        ogs_assert(r != OGS_ERROR);
        return true;
    }

    if (!SESSION_CONTEXT_IS_AVAILABLE(mme_ue)) {
        if (target_enb)
            return false;
        ogs_error("No Session Context : IMSI[%s]", mme_ue->imsi_bcd);
        r = s1ap_send_handover_preparation_failure(source_ue,
                S1AP_Cause_PR_nas, S1AP_CauseNas_authentication_failure);
        ogs_expect(r == OGS_OK);
        ogs_assert(r != OGS_ERROR);
        return true;
    }

    if (!ACTIVE_EPS_BEARERS_IS_AVAIABLE(mme_ue)) {
        if (target_enb)
            return false;
        ogs_error("No active EPS bearers : IMSI[%s]", mme_ue->imsi_bcd);
        r = s1ap_send_handover_preparation_failure(source_ue,
                S1AP_Cause_PR_nas, S1AP_CauseNas_authentication_failure);
        ogs_expect(r == OGS_OK);
        ogs_assert(r != OGS_ERROR);
        return true;
    }

    if (MME_S10_IS_TARGET(mme_ue) || mme_ue->s10.state ==
            MME_S10_SRC_COMPLETING) {
        /*
         * The previous S10 relocation of this UE is not finished (e.g. the
         * PGW path switch of step 16 is pending): a new handover now would
         * mix the two procedures.
         */
        source_ue->handover_type = S1AP_HandoverType_intralte;
        mme_ue->nhcc++;
        ogs_kdf_nh_enb(mme_ue->kasme, mme_ue->nh, mme_ue->nh);

        ogs_warn("[%s] Handover Required during S10 relocation state[%d]: "
                "rejected", mme_ue->imsi_bcd, mme_ue->s10.state);
        r = s1ap_send_handover_preparation_failure(source_ue,
                S1AP_Cause_PR_radioNetwork,
                S1AP_CauseRadioNetwork_unspecified);
        ogs_expect(r == OGS_OK);
        return true;
    }

    /* Forwarding tunnels of a previous S10 handover still pending */
    if (mme_s10_timer_is_running(mme_ue, MME_S10_TIMER_FWD))
        mme_s10_target_forwarding_done(mme_ue);

    if (target_enb)
        return false;

    source_ue->handover_type = S1AP_HandoverType_intralte;

    /*
     * Fresh {NH, NCC} for the target eNB (TS 33.401 7.2.8.4.3). On the
     * S10 path the pair travels to the target MME in the MM Context.
     */
    mme_ue->nhcc++;
    ogs_kdf_nh_enb(mme_ue->kasme, mme_ue->nh, mme_ue->nh);

    /* Target eNB belongs to another MME: relocate via S10 */
    handover_required_s10(source_ue, mme_ue, Cause, TargetID,
            Container, target_enb_id);
    return true;
}

/* s1ap_handle_handover_cancel(), once the source S1 context is found */
bool mme_s10_handle_handover_cancel(enb_ue_t *source_ue)
{
    int r;

    ogs_assert(source_ue);

    /*
     * Source side of an S10 relocation: there is no local target context.
     * Remove the indirect tunnels on the source SGW, then acknowledge
     * (the response handler sends Handover Cancel Acknowledge). The target
     * MME keeps its context until Relocation Cancel is implemented.
     */
    {
        mme_ue_t *s10_mme_ue = mme_ue_find_by_id(source_ue->mme_ue_id);
        if (s10_mme_ue &&
            (s10_mme_ue->s10.state == MME_S10_SRC_REQUESTED ||
             s10_mme_ue->s10.state == MME_S10_SRC_FORWARDING ||
             s10_mme_ue->s10.state == MME_S10_SRC_PREPARED)) {
            ogs_warn("[%s] Handover Cancel during S10 relocation state[%d]: "
                    "Relocation Cancel to the target MME",
                    s10_mme_ue->imsi_bcd, s10_mme_ue->s10.state);
            s10_mme_ue->s10.state = MME_S10_NONE;
            mme_s10_timer_stop(s10_mme_ue, MME_S10_TIMER_GUARD);
            /* TS 23.401 5.5.2.5: the target releases what it prepared */
            r = mme_gtp_send_relocation_cancel_request(s10_mme_ue);
            ogs_expect(r == OGS_OK);
            if (mme_ue_have_indirect_tunnel(s10_mme_ue) == true) {
                r = mme_gtp_send_delete_indirect_data_forwarding_tunnel_request(
                        source_ue, s10_mme_ue,
                        OGS_GTP_DELETE_INDIRECT_HANDOVER_CANCEL);
                ogs_expect(r == OGS_OK);
            } else {
                r = s1ap_send_handover_cancel_ack(source_ue);
                ogs_expect(r == OGS_OK);
            }
            return true;
        }
    }


    return false;
}

/*****************************************************************************
 * mme-s11-handler.c
 *****************************************************************************/

/* mme_s11_create_session_fail() */
bool mme_s10_create_session_fail(
        mme_ue_t *mme_ue, int create_action, const char *reason)
{
    if (create_action != OGS_GTP_CREATE_IN_S10_HANDOVER)
        return false;

    /* Never release towards the PGW here: it serves the source side */
    mme_s10_target_fail(mme_ue, OGS_GTP2_CAUSE_RELOCATION_FAILURE,
            reason ? reason : "Create Session Response failure");
    return true;
}

/* mme_s11_handle_create_session_response(), the create action branches */
bool mme_s10_create_session_done(
        enb_ue_t *enb_ue, mme_ue_t *mme_ue, int create_action)
{
    if (create_action != OGS_GTP_CREATE_IN_S10_HANDOVER)
        return false;

    /* Step 4a: next PDN, or step 5 once every PDN is set up */
    mme_s10_target_session_created(enb_ue, mme_ue);
    return true;
}

/* mme_s11_handle_modify_bearer_response(), actions without own branch */
void mme_s10_modify_bearer_done(
        enb_ue_t *enb_ue, mme_ue_t *mme_ue, int modify_action)
{
    if (modify_action == OGS_GTP_MODIFY_IN_S10_HANDOVER) {
        /* S10 relocation, step 16 done */
        mme_s10_target_handover_complete(enb_ue, mme_ue);
        return;
    }

    /*
     * S10: user plane up after the re-anchor paging, PDNs move now. A
     * re-anchored PDN being re-created moves the next one only when it is
     * fully up (UE accepted, Modify Bearer answered), so the UE never has
     * one PDN pending and the other being released.
     */
    if (mme_ue->s10.reanchor_now)
        mme_s10_reanchor_next(mme_ue);
}

/* mme_s11_handle_delete_session_response(), before the action branches */
bool mme_s10_delete_session_done(mme_ue_t *mme_ue, int action)
{
    if (action != OGS_GTP_DELETE_IN_S10_HANDOVER)
        return false;

    /* Failed S10 relocation: remove the target context at the end.
     * mme_ue_remove() clears the sessions, so nothing else here. */
    GTP_COUNTER_CHECK(mme_ue, GTP_COUNTER_DELETE_SESSION_BY_S10_HANDOVER,
        mme_s10_target_cleanup_done(mme_ue);
    );
    return true;
}

/*
 * mme_s11_handle_create_indirect_data_forwarding_tunnel_response(), once
 * the UE context is found
 */
bool mme_s10_create_indirect_tunnel_response(
        enb_ue_t *source_ue, mme_ue_t *mme_ue, mme_ue_t *mme_ue_from_teid,
        ogs_gtp2_create_indirect_data_forwarding_tunnel_response_t *rsp)
{
    /* Target side of an S10 relocation: step 6a */
    if (MME_S10_IS_TARGET(mme_ue)) {
        mme_s10_handle_create_indirect_data_forwarding_tunnel_response(
                mme_ue, mme_ue_from_teid, rsp);
        return true;
    }

    /*
     * Source side of an S10 relocation: step 8a. The intra-MME failure
     * handling would delete the UE's sessions; the S10 one sends a
     * Handover Preparation Failure instead.
     */
    if (mme_ue->s10.state == MME_S10_SRC_FORWARDING) {
        mme_s10_source_handle_create_indirect_data_forwarding_tunnel_response(
                source_ue, mme_ue, mme_ue_from_teid, rsp);
        return true;
    }

    return false;
}

/*
 * mme_s11_handle_delete_indirect_data_forwarding_tunnel_response(), once
 * the UE context is found
 */
bool mme_s10_delete_indirect_tunnel_response(mme_ue_t *mme_ue, int action,
        ogs_gtp2_delete_indirect_data_forwarding_tunnel_response_t *rsp)
{
    uint8_t c = OGS_GTP2_CAUSE_UNDEFINED_VALUE;

    /*
     * S10 relocation (steps 20a/b, 21a/b): only the forwarding tunnels are
     * concerned. Never fall into the error handling of the caller, which
     * would delete the UE's sessions.
     */
    if (action != OGS_GTP_DELETE_INDIRECT_S10_TARGET &&
        action != OGS_GTP_DELETE_INDIRECT_S10_SOURCE &&
        action != OGS_GTP_DELETE_INDIRECT_S10_CANCEL)
        return false;

    if (rsp->cause.presence && rsp->cause.data)
        c = ((ogs_gtp2_cause_t *)rsp->cause.data)->value;
    if (c == OGS_GTP2_CAUSE_REQUEST_ACCEPTED)
        ogs_info("[%s] S10: indirect forwarding tunnels deleted on the "
                "%s SGW", mme_ue->imsi_bcd,
                action == OGS_GTP_DELETE_INDIRECT_S10_TARGET ?
                    "target" : "source");
    else
        ogs_warn("[%s] S10: Delete Indirect Data Forwarding Tunnel "
                "cause[%d]", mme_ue->imsi_bcd, c);
    if (action == OGS_GTP_DELETE_INDIRECT_S10_SOURCE)
        mme_s10_source_delete_sessions(mme_ue);     /* step 19c */
    return true;
}

/*****************************************************************************
 * mme-s11-build.c
 *****************************************************************************/

/*
 * mme_s11_build_delete_session_request() Indication: Scope Indication only
 * (delete on the SGW, not on the PGW) for these S10 cases.
 */
bool mme_s10_delete_session_scope_only(mme_ue_t *mme_ue, mme_sess_t *sess,
        int action)
{
    ogs_assert(sess);

    return
        /* S10 relocation failed: delete on the target SGW only, the PGW
         * session still belongs to the source side */
        action == OGS_GTP_DELETE_IN_S10_HANDOVER ||
        /*
         * A session that arrived over S10 and whose S5 path was never
         * switched here (relocation unfinished or abandoned, e.g. the UE
         * attaches again on this MME): the PGW session belongs to the
         * source side. src.relocated is cleared when the relocation
         * completes (step 17).
         */
        sess->s10.src.relocated ||
        /*
         * Source side of an S10 relocation (Handover Command sent): the
         * PGW session moves with the UE to the target SGW; deleting it
         * from here would cut the UE's PDN connection.
         */
        MME_S10_IS_SOURCE(mme_ue);
}

/*****************************************************************************
 * mme-path.c
 *****************************************************************************/

/* mme_send_after_paging(), paging types without own branch */
bool mme_s10_after_paging(mme_ue_t *mme_ue, bool failed)
{
    if (mme_ue->paging.type != MME_PAGING_TYPE_S10_REANCHOR)
        return false;

    mme_s10_reanchor_after_paging(mme_ue, failed);
    return true;
}

/*****************************************************************************
 * mme-sm.c
 *****************************************************************************/

/* mme_state_operational(), a dedicated bearer was deactivated and removed */
void mme_s10_on_dedicated_bearer_removed(mme_ue_t *mme_ue, mme_sess_t *sess)
{
    /* S10: a PDN waiting for its call to end to be re-anchored */
    if (sess->s10.reanchor_pending)
        mme_s10_reanchor_next(mme_ue);
}

/* mme_state_operational(), Update Location Answer */
bool mme_s10_handle_ula_after_relocation(
        mme_ue_t *mme_ue, ogs_diam_s6a_message_t *s6a_message)
{
    if (mme_ue->s10.ulr_pending &&
        mme_ue->nas_eps.type != MME_EPS_TYPE_ATTACH_REQUEST &&
        mme_ue->nas_eps.type != MME_EPS_TYPE_TAU_REQUEST) {
        /* after an S10 relocation: no attach/TAU to continue */
        mme_s10_handle_ula(mme_ue, s6a_message);
        return true;
    }
    return false;
}

/*****************************************************************************
 * emm-sm.c
 *****************************************************************************/

/*
 * common_register_state(), EMM messages without own branch: GUTI
 * Reallocation Complete, e.g. after an inter-MME S1 handover (S10).
 */
bool mme_s10_handle_emm_message(mme_ue_t *mme_ue, mme_event_t *e,
        ogs_nas_eps_message_t *message)
{
    ogs_nas_security_header_type_t h;

    ogs_assert(mme_ue);
    ogs_assert(e);
    ogs_assert(message);

    if (message->emm.h.message_type != OGS_NAS_EPS_GUTI_REALLOCATION_COMPLETE)
        return false;

    h.type = e->nas_type;
    if (h.integrity_protected == 0) {
        ogs_error("[%s] GUTI Reallocation Complete not integrity "
                "protected", mme_ue->imsi_bcd);
        return true;
    }
    if (MME_NEXT_GUTI_IS_AVAILABLE(mme_ue)) {
        ogs_info("[%s] GUTI Reallocation Complete: "
                "GUTI[G:%d,C:%d,M_TMSI:0x%x]", mme_ue->imsi_bcd,
                mme_ue->next.guti.mme_gid, mme_ue->next.guti.mme_code,
                mme_ue->next.guti.m_tmsi);
        mme_ue_confirm_guti(mme_ue);
    }
    return true;
}

/*****************************************************************************
 * nas-path.c
 *****************************************************************************/

/*
 * nas_eps_send_deactivate_bearer_context_request(): S10 re-anchoring asks
 * the UE to re-establish the PDN (#39, reactivation requested).
 */
ogs_nas_esm_cause_t mme_s10_deactivate_esm_cause(
        mme_bearer_t *bearer, ogs_nas_esm_cause_t esm_cause)
{
    mme_sess_t *dsess = NULL;

    ogs_assert(bearer);
    dsess = mme_sess_find_by_id(bearer->sess_id);
    if (dsess && dsess->s10.deactivate_esm_cause)
        return dsess->s10.deactivate_esm_cause;
    return esm_cause;
}

/*****************************************************************************
 * sgsap-handler.c
 *****************************************************************************/

/*
 * sgsap_handle_detach_ack(), UE without S1 context.
 *
 * Network-initiated detach of an idle UE: the VLR has confirmed, now
 * delete the sessions and remove the UE context locally, as the non-SGs
 * implicit detach path does. Without this the context of a UE registered
 * for SGs (combined attach) stayed forever after an implicit detach, with
 * its sessions, and e.g. blocked every S10 Forward Relocation Request for
 * that IMSI. Found in the S10 tests.
 */
bool mme_s10_sgsap_detach_ack_idle(mme_ue_t *mme_ue)
{
    ogs_assert(mme_ue);

    if (mme_ue->detach_type != MME_DETACH_TYPE_MME_IMPLICIT &&
        mme_ue->detach_type != MME_DETACH_TYPE_HSS_EXPLICIT)
        return false;

    ogs_info("[%s] SGsAP detach acknowledged: detaching idle UE "
            "(no S1 context)", mme_ue->imsi_bcd);
    mme_ue->ue_context_will_remove = false;
    mme_send_delete_session_or_detach(NULL, mme_ue);
    /*
     * No session left to delete: nothing will come back from the SGW,
     * so remove the context here (outside the EMM FSM, so it is safe).
     * With sessions, the last Delete Session Response removes it.
     */
    if (mme_ue->ue_context_will_remove && mme_sess_count(mme_ue) == 0)
        MME_UE_REMOVE_WITH_PAGING_FAIL(mme_ue);
    return true;
}
