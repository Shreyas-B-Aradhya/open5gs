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

#ifndef MME_S10_PATH_H
#define MME_S10_PATH_H

#include "mme-context.h"

#ifdef __cplusplus
extern "C" {
#endif

/* S10 requests to the peer MME (mme-s10-path.c) */
int mme_gtp_send_forward_relocation_request(
        enb_ue_t *source_ue, mme_ue_t *mme_ue, mme_s10_peer_t *peer,
        ogs_gtp2_target_identification_t *target,
        ogs_gtp2_f_cause_t *s1ap_cause,
        const uint8_t *container, uint16_t container_len);
int mme_gtp_send_relocation_cancel_request(mme_ue_t *mme_ue);
int mme_gtp_send_forward_relocation_complete_notification(
        enb_ue_t *target_ue, mme_ue_t *mme_ue);
int mme_gtp_send_forward_access_context_notification(
        enb_ue_t *source_ue, mme_ue_t *mme_ue,
        const uint8_t *container, int container_len);

/* S11 requests with S10 contents or S10 handling (mme-s10-path.c) */
int mme_s10_send_create_session_request(enb_ue_t *enb_ue, mme_sess_t *sess);
int mme_s10_send_delete_indirect_data_forwarding_tunnel_request(
        enb_ue_t *enb_ue, mme_ue_t *mme_ue, int action);

/* NAS (mme-s10-path.c) */
int mme_s10_send_guti_reallocation_command(mme_ue_t *mme_ue);

/* S10 timers, created on first use (mme-s10-context.c) */
void mme_s10_timer_start(mme_ue_t *mme_ue, int timer_id, ogs_time_t duration);
void mme_s10_timer_stop(mme_ue_t *mme_ue, int timer_id);
bool mme_s10_timer_is_running(mme_ue_t *mme_ue, int timer_id);

#ifdef __cplusplus
}
#endif

#endif /* MME_S10_PATH_H */
