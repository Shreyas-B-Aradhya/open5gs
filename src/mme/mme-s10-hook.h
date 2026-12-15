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
 * S10 inter-MME handover: the hooks called from the upstream MME code.
 *
 * Every S10 decision is taken in the mme-s10-*.c files. The upstream files
 * only call these functions, each at one place, mostly as
 *     if (mme_s10_xxx(...)) return;
 * where true means "this was an S10 case and it has been handled".
 * With no mme.s10 peer configured none of them changes anything.
 */

#ifndef MME_S10_HOOK_H
#define MME_S10_HOOK_H

#include "mme-context.h"
#include "mme-event.h"
#include "mme-s10-handler.h"

#ifdef __cplusplus
extern "C" {
#endif

/* mme-context.c (implemented in mme-s10-context.c) */
void mme_s10_context_init(void);
void mme_s10_context_final(void);
bool mme_s10_parse_config(const char *mme_key, ogs_yaml_iter_t *mme_iter);
void mme_s10_ue_remove(mme_ue_t *mme_ue);
void mme_s10_on_new_s1_context(enb_ue_t *enb_ue, mme_ue_t *mme_ue);

/* mme-sm.c (mme-s10-sm.c, mme-s10-path.c, mme-s10-hook.c) */
void mme_s10_handle_event(mme_event_t *e);
void mme_s10_send_echo_requests(void);
void mme_s10_on_dedicated_bearer_removed(mme_ue_t *mme_ue, mme_sess_t *sess);
bool mme_s10_handle_ula_after_relocation(
        mme_ue_t *mme_ue, ogs_diam_s6a_message_t *s6a_message);

/* mme-gtp-path.c (mme-s10-path.c) */
mme_event_t *mme_s10_gtp_recv_event(const ogs_sockaddr_t *from);
void mme_s10_gtp_open(void);
bool mme_s10_gtp_timeout(ogs_gtp_xact_t *xact,
        mme_ue_t *mme_ue, enb_ue_t *enb_ue, uint8_t type);

/* s1ap-handler.c (mme-s10-hook.c; the other S1AP hooks are the
 * mme_s10_handle_*() functions of mme-s10-handler.h) */
bool mme_s10_handle_ue_context_release_request(
        enb_ue_t *enb_ue, S1AP_Cause_t *Cause);
void mme_s10_before_s1_normal_release(enb_ue_t *enb_ue, mme_ue_t *mme_ue);
void mme_s10_on_s1_normal_release(mme_ue_t *mme_ue);
bool mme_s10_handle_handover_required(enb_ue_t *source_ue,
        mme_enb_t *target_enb, uint32_t target_enb_id,
        S1AP_Cause_t *Cause, S1AP_TargetID_t *TargetID,
        S1AP_Source_ToTarget_TransparentContainer_t *Container);
bool mme_s10_handle_handover_cancel(enb_ue_t *source_ue);

/* mme-s11-handler.c (mme-s10-hook.c) */
bool mme_s10_create_session_fail(
        mme_ue_t *mme_ue, int create_action, const char *reason);
bool mme_s10_create_session_done(
        enb_ue_t *enb_ue, mme_ue_t *mme_ue, int create_action);
void mme_s10_modify_bearer_done(
        enb_ue_t *enb_ue, mme_ue_t *mme_ue, int modify_action);
bool mme_s10_delete_session_done(mme_ue_t *mme_ue, int action);
bool mme_s10_create_indirect_tunnel_response(
        enb_ue_t *source_ue, mme_ue_t *mme_ue, mme_ue_t *mme_ue_from_teid,
        ogs_gtp2_create_indirect_data_forwarding_tunnel_response_t *rsp);
bool mme_s10_delete_indirect_tunnel_response(mme_ue_t *mme_ue, int action,
        ogs_gtp2_delete_indirect_data_forwarding_tunnel_response_t *rsp);

/* mme-s11-build.c (mme-s10-hook.c) */
bool mme_s10_delete_session_scope_only(mme_ue_t *mme_ue, mme_sess_t *sess,
        int action);

/* mme-path.c (mme-s10-hook.c; mme_s10_release_on_detach() of
 * mme-s10-handler.h) */
bool mme_s10_after_paging(mme_ue_t *mme_ue, bool failed);

/* emm-sm.c (mme-s10-hook.c) */
bool mme_s10_handle_emm_message(mme_ue_t *mme_ue, mme_event_t *e,
        ogs_nas_eps_message_t *message);

/* nas-path.c (mme-s10-hook.c) */
ogs_nas_esm_cause_t mme_s10_deactivate_esm_cause(
        mme_bearer_t *bearer, ogs_nas_esm_cause_t esm_cause);

/* sgsap-handler.c (mme-s10-hook.c) */
bool mme_s10_sgsap_detach_ack_idle(mme_ue_t *mme_ue);

#ifdef __cplusplus
}
#endif

#endif /* MME_S10_HOOK_H */
