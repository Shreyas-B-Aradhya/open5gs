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
 * SGW-C, S1 handover with SGW relocation (TS 23.401 5.5.1.2.2), used by
 * the S10 inter-MME handover, and the PFCP bearer list fix found in those
 * tests. The upstream SGW-C files only call these functions (hooks).
 */

#ifndef SGWC_S1HO_HANDLER_H
#define SGWC_S1HO_HANDLER_H

#include "context.h"

#ifdef __cplusplus
extern "C" {
#endif

/* pfcp-path.c, s11-handler.c, context.c: bearer_to_modify_list membership */
void sgwc_bearer_link_to_modify(sgwc_bearer_t *bearer, ogs_pfcp_xact_t *xact);
void sgwc_bearer_unlink_to_modify(sgwc_bearer_t *bearer);

/* s11-handler.c: Create Session Request with the PGW-U known already */
void sgwc_s1ho_ul_pdr_remove_gtpu_header(sgwc_tunnel_t *ul_tunnel);

/* sxa-handler.c */
bool sgwc_s1ho_handle_session_establishment(sgwc_sess_t *sess,
        ogs_gtp_xact_t *s11_xact,
        ogs_gtp2_create_session_request_t *create_session_request,
        ogs_gtp2_indication_t *indication, ogs_gtp2_f_teid_t *pgw_s5c_teid);
int sgwc_s1ho_send_s5_modify_bearer_requests(
        sgwc_ue_t *sgwc_ue, ogs_gtp_xact_t *s11_xact);

/* s5c-handler.c */
bool sgwc_s1ho_handle_s5_modify_bearer_response(sgwc_sess_t *sess,
        ogs_gtp_xact_t *s5c_xact, ogs_gtp2_modify_bearer_response_t *rsp);

#ifdef __cplusplus
}
#endif

#endif /* SGWC_S1HO_HANDLER_H */
