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

#include "mme-context.h"

#include "mme-s10-build.h"
#include "mme-s10-mm-context.h"
#include "mme-sm.h"
#include "nas-security.h"

#define S10_TARGET_ID_BUF_LEN   16
#define S10_F_CAUSE_BUF_LEN     8
#define S10_BEARER_QOS_BUF_LEN  22

/*
 * Fill the MM Context from the UE's current EPS security context.
 * The {NH, NCC} pair is the fresh one computed on Handover Required
 * (TS 33.401 7.2.8.4.3): the target MME hands it to the target eNB.
 */
static void fill_mm_context(mme_s10_mm_context_t *ctx, mme_ue_t *mme_ue)
{
    memset(ctx, 0, sizeof(*ctx));

    ctx->ksi_asme = mme_ue->nas_eps.mme.ksi & 0x07;
    ctx->nas_int_alg = mme_ue->selected_int_algorithm;
    ctx->nas_enc_alg = mme_ue->selected_enc_algorithm;
    ctx->nas_dl_count = mme_ue->dl_count & 0xffffff;
    ctx->nas_ul_count = mme_ue->ul_count.i32 & 0xffffff;
    memcpy(ctx->kasme, mme_ue->kasme, sizeof(ctx->kasme));

    ctx->nhi = true;
    memcpy(ctx->nh, mme_ue->nh, sizeof(ctx->nh));
    ctx->ncc = mme_ue->nhcc;

    /* UE-AMBR in kbps */
    if (mme_ue->ambr.uplink || mme_ue->ambr.downlink) {
        ctx->sambri = true;
        ctx->sub_ue_ambr_ul = mme_ue->ambr.uplink / 1000;
        ctx->sub_ue_ambr_dl = mme_ue->ambr.downlink / 1000;
    }

    memcpy(&ctx->ue_network_capability, &mme_ue->ue_network_capability,
            sizeof(ctx->ue_network_capability));
    memcpy(&ctx->ms_network_capability, &mme_ue->ms_network_capability,
            sizeof(ctx->ms_network_capability));

    if (mme_ue->imeisv_len > 0 && mme_ue->imeisv_len <= MME_S10_MEI_MAX_LEN) {
        ctx->mei_len = mme_ue->imeisv_len;
        memcpy(ctx->mei, mme_ue->imeisv, mme_ue->imeisv_len);
    }
}

ogs_pkbuf_t *mme_s10_build_forward_relocation_request(
        uint8_t type, mme_ue_t *mme_ue, sgw_ue_t *sgw_ue,
        ogs_gtp2_target_identification_t *target,
        ogs_gtp2_f_cause_t *s1ap_cause,
        const uint8_t *container, uint16_t container_len)
{
    int rv, len;
    int16_t size;
    ogs_gtp2_s10_message_t gtp_message;
    ogs_gtp2_forward_relocation_request_t *req =
        &gtp_message.forward_relocation_request;

    ogs_gtp2_f_teid_t mme_s10_teid, sgw_s11_teid;
    ogs_gtp2_f_container_t f_container;
    uint8_t f_container_buf[OGS_MAX_SDU_LEN];
    uint8_t target_id_buf[S10_TARGET_ID_BUF_LEN];
    uint8_t f_cause_buf[S10_F_CAUSE_BUF_LEN];
    mme_s10_mm_context_t mm_ctx;
    uint8_t mm_ctx_buf[MME_S10_MM_CONTEXT_MAX_LEN];

    /* PDN Connections: storage referenced by the IEs until the message is built */
    int i, j;
    mme_sess_t *sess = NULL;
    mme_bearer_t *bearer = NULL;
    char apn[OGS_MAX_NUM_OF_SESS][OGS_MAX_APN_LEN+1];
    uint32_t ue_ipv4[OGS_MAX_NUM_OF_SESS];
    ogs_gtp2_ambr_t ambr[OGS_MAX_NUM_OF_SESS];
    ogs_gtp2_f_teid_t pgw_s5c_teid[OGS_MAX_NUM_OF_SESS];
    int pgw_s5c_len[OGS_MAX_NUM_OF_SESS];
    ogs_gtp2_f_teid_t sgw_s1u_teid[OGS_MAX_NUM_OF_SESS][OGS_BEARER_PER_UE];
    int sgw_s1u_len[OGS_MAX_NUM_OF_SESS][OGS_BEARER_PER_UE];
    ogs_gtp2_f_teid_t pgw_s5u_teid[OGS_MAX_NUM_OF_SESS][OGS_BEARER_PER_UE];
    int pgw_s5u_len[OGS_MAX_NUM_OF_SESS][OGS_BEARER_PER_UE];
    ogs_gtp2_bearer_qos_t bearer_qos[OGS_MAX_NUM_OF_SESS][OGS_BEARER_PER_UE];
    uint8_t bearer_qos_buf[OGS_MAX_NUM_OF_SESS][OGS_BEARER_PER_UE]
                          [S10_BEARER_QOS_BUF_LEN];

    ogs_assert(mme_ue);
    ogs_assert(sgw_ue);
    ogs_assert(sgw_ue->gnode);
    ogs_assert(target);
    ogs_assert(s1ap_cause);
    ogs_assert(container);

    if (!mme_ue->imsi_len) {
        ogs_error("No IMSI");
        return NULL;
    }

    /* 1 octet container type + container */
    if ((size_t)container_len + 1 > sizeof(f_container_buf)) {
        ogs_error("Transparent container too large [%d]", container_len);
        return NULL;
    }

    ogs_debug("Forward Relocation Request");

    memset(&gtp_message, 0, sizeof(ogs_gtp2_s10_message_t));

    /* IMSI */
    req->imsi.presence = 1;
    req->imsi.data = mme_ue->imsi;
    req->imsi.len = mme_ue->imsi_len;

    /*
     * Sender F-TEID for Control Plane (S10 MME GTP-C).
     *
     * NOTE: For now the local TEID reuses mme_ue->mme_s11_teid, which is
     * unique per UE and already indexed for lookup. A dedicated S10 TEID
     * is a later decision.
     */
    memset(&mme_s10_teid, 0, sizeof(ogs_gtp2_f_teid_t));
    mme_s10_teid.interface_type = OGS_GTP2_F_TEID_S10_MME_GTP_C;
    mme_s10_teid.teid = htobe32(mme_ue->mme_s11_teid);
    rv = ogs_gtp2_sockaddr_to_f_teid(
            ogs_gtp_self()->gtpc_addr, ogs_gtp_self()->gtpc_addr6,
            &mme_s10_teid, &len);
    if (rv != OGS_OK) {
        ogs_error("No local GTP-C address for the Sender F-TEID");
        return NULL;
    }
    req->sender_s_f_teid_for_control_plane.presence = 1;
    req->sender_s_f_teid_for_control_plane.data = &mme_s10_teid;
    req->sender_s_f_teid_for_control_plane.len = len;

    /* SGW S11/S4 IP address and TEID for Control Plane */
    memset(&sgw_s11_teid, 0, sizeof(ogs_gtp2_f_teid_t));
    sgw_s11_teid.interface_type = OGS_GTP2_F_TEID_S11_S4_SGW_GTP_C;
    sgw_s11_teid.teid = htobe32(sgw_ue->sgw_s11_teid);
    if (sgw_ue->gnode->addr.ogs_sa_family == AF_INET6)
        rv = ogs_gtp2_sockaddr_to_f_teid(
                NULL, &sgw_ue->gnode->addr, &sgw_s11_teid, &len);
    else
        rv = ogs_gtp2_sockaddr_to_f_teid(
                &sgw_ue->gnode->addr, NULL, &sgw_s11_teid, &len);
    if (rv != OGS_OK) {
        ogs_error("No SGW address for the S11 F-TEID");
        return NULL;
    }
    req->sgw_s11_s4_ip_address_and_teid_for_control_plane.presence = 1;
    req->sgw_s11_s4_ip_address_and_teid_for_control_plane.data =
        &sgw_s11_teid;
    req->sgw_s11_s4_ip_address_and_teid_for_control_plane.len = len;

    /*
     * MME/SGSN/AMF UE EPS PDN Connections (TS 29.274 Table 7.3.1-2): one
     * grouped IE per session with its APN, default bearer, PGW S5/S8 control
     * F-TEID, AMBR and bearer contexts (EBI, SGW S1-U F-TEID, PGW S5/S8-U
     * F-TEID, bearer QoS).
     *
     * Not carried yet: the TFT of dedicated bearers and the UE IPv6 address.
     */
    i = 0;
    ogs_list_for_each(&mme_ue->sess_list, sess) {
        ogs_session_t *session = sess->session;
        mme_bearer_t *default_bearer = mme_default_bearer_in_sess(sess);
        ogs_gtp2_tlv_s10_pdn_connection_t *pdn = NULL;

        if (!session || !session->name || !default_bearer) {
            ogs_error("Session without APN or default bearer");
            return NULL;
        }
        /*
         * A PDN connection being released (e.g. UE-requested PDN
         * disconnect in progress) is not relocated: its SGW session may
         * already be gone, which would fail the indirect forwarding setup.
         */
        if (!OGS_FSM_CHECK(&default_bearer->sm, esm_state_active)) {
            ogs_warn("[%s] APN[%s] not active, not relocated",
                    mme_ue->imsi_bcd, session->name);
            continue;
        }
        if (i >= OGS_MAX_NUM_OF_SESS) {
            ogs_error("Too many sessions");
            return NULL;
        }

        pdn = &req->mme_sgsn_amf_ue_eps_pdn_connections[i];
        pdn->presence = 1;

        /* APN */
        {
            int apn_len = ogs_fqdn_build(apn[i], sizeof(apn[i]),
                    session->name, strlen(session->name));
            if (apn_len < 0) {
                ogs_error("APN too long [%s]", session->name);
                return NULL;
            }
            pdn->apn.presence = 1;
            pdn->apn.len = apn_len;
            pdn->apn.data = apn[i];
        }

        /* Selection Mode */
        pdn->selection_mode.presence = 1;
        pdn->selection_mode.u8 =
            OGS_GTP2_SELECTION_MODE_MS_OR_NETWORK_PROVIDED_APN;

        /*
         * UE IPv4 Address. The address the PGW assigned is kept in sess->paa
         * (session->ue_ip is deliberately left alone after the Create
         * Session Response: it only holds the subscribed static address).
         * So read sess->paa first and fall back to the static address.
         */
        {
            ogs_ip_t ue_ip;

            memset(&ue_ip, 0, sizeof(ue_ip));
            if (sess->paa.session_type != OGS_PDU_SESSION_TYPE_IPV4 &&
                sess->paa.session_type != OGS_PDU_SESSION_TYPE_IPV4V6)
                ue_ip = session->ue_ip;
            else if (ogs_paa_to_ip(&sess->paa, &ue_ip) != OGS_OK)
                ue_ip = session->ue_ip;

            if (ue_ip.ipv4) {
                ue_ipv4[i] = ue_ip.addr;
                pdn->ipv4_address.presence = 1;
                pdn->ipv4_address.data = &ue_ipv4[i];
                pdn->ipv4_address.len = OGS_IPV4_LEN;
            }
        }

        /* Linked EPS Bearer ID */
        pdn->linked_eps_bearer_id.presence = 1;
        pdn->linked_eps_bearer_id.u8 = default_bearer->ebi;

        /* PGW S5/S8 Address for Control Plane (F-TEID, instance 0) */
        memset(&pgw_s5c_teid[i], 0, sizeof(ogs_gtp2_f_teid_t));
        pgw_s5c_teid[i].interface_type = OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C;
        pgw_s5c_teid[i].teid = htobe32(sess->pgw_s5c_teid);
        if (ogs_gtp2_ip_to_f_teid(&sess->pgw_s5c_ip,
                    &pgw_s5c_teid[i], &pgw_s5c_len[i]) != OGS_OK) {
            ogs_error("No PGW S5/S8 control address for APN[%s]",
                    session->name);
            return NULL;
        }
        pdn->pgw_s5_s8_ip_address_for_control_plane_or_pmip.presence = 1;
        pdn->pgw_s5_s8_ip_address_for_control_plane_or_pmip.data =
            &pgw_s5c_teid[i];
        pdn->pgw_s5_s8_ip_address_for_control_plane_or_pmip.len =
            pgw_s5c_len[i];

        /* APN-AMBR (kbps) */
        if (session->ambr.uplink || session->ambr.downlink) {
            memset(&ambr[i], 0, sizeof(ogs_gtp2_ambr_t));
            ambr[i].uplink = htobe32(session->ambr.uplink / 1000);
            ambr[i].downlink = htobe32(session->ambr.downlink / 1000);
            pdn->aggregate_maximum_bit_rate.presence = 1;
            pdn->aggregate_maximum_bit_rate.data = &ambr[i];
            pdn->aggregate_maximum_bit_rate.len = sizeof(ambr[i]);
        }

        /* Bearer Contexts */
        j = 0;
        ogs_list_for_each(&sess->bearer_list, bearer) {
            ogs_gtp2_tlv_bearer_context_t *bc = NULL;
            ogs_qos_t *qos = NULL;

            if (j >= OGS_BEARER_PER_UE) {
                ogs_error("Too many bearers");
                return NULL;
            }
            if (!OGS_FSM_CHECK(&bearer->sm, esm_state_active))
                continue;

            bc = &pdn->bearer_contexts[j];
            bc->presence = 1;
            bc->eps_bearer_id.presence = 1;
            bc->eps_bearer_id.u8 = bearer->ebi;

            /* SGW S1/S4/S12 Address and TEID for user plane (instance 0) */
            memset(&sgw_s1u_teid[i][j], 0, sizeof(ogs_gtp2_f_teid_t));
            sgw_s1u_teid[i][j].interface_type =
                OGS_GTP2_F_TEID_S1_U_SGW_GTP_U;
            sgw_s1u_teid[i][j].teid = htobe32(bearer->sgw_s1u_teid);
            if (ogs_gtp2_ip_to_f_teid(&bearer->sgw_s1u_ip,
                        &sgw_s1u_teid[i][j], &sgw_s1u_len[i][j]) == OGS_OK) {
                bc->s1_u_enodeb_f_teid.presence = 1;
                bc->s1_u_enodeb_f_teid.data = &sgw_s1u_teid[i][j];
                bc->s1_u_enodeb_f_teid.len = sgw_s1u_len[i][j];
            }

            /* PGW S5/S8 Address and TEID for user plane (instance 1) */
            memset(&pgw_s5u_teid[i][j], 0, sizeof(ogs_gtp2_f_teid_t));
            pgw_s5u_teid[i][j].interface_type =
                OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;
            pgw_s5u_teid[i][j].teid = htobe32(bearer->pgw_s5u_teid);
            if (ogs_gtp2_ip_to_f_teid(&bearer->pgw_s5u_ip,
                        &pgw_s5u_teid[i][j], &pgw_s5u_len[i][j]) == OGS_OK) {
                bc->s4_u_sgsn_f_teid.presence = 1;
                bc->s4_u_sgsn_f_teid.data = &pgw_s5u_teid[i][j];
                bc->s4_u_sgsn_f_teid.len = pgw_s5u_len[i][j];
            }

            /* Bearer Level QoS: the default bearer uses the session QoS */
            qos = (bearer == default_bearer) ? &session->qos : &bearer->qos;
            memset(&bearer_qos[i][j], 0, sizeof(ogs_gtp2_bearer_qos_t));
            bearer_qos[i][j].qci = qos->index;
            bearer_qos[i][j].priority_level = qos->arp.priority_level;
            bearer_qos[i][j].pre_emption_capability =
                qos->arp.pre_emption_capability;
            bearer_qos[i][j].pre_emption_vulnerability =
                qos->arp.pre_emption_vulnerability;
            if (bearer != default_bearer) {
                bearer_qos[i][j].ul_mbr = qos->mbr.uplink;
                bearer_qos[i][j].dl_mbr = qos->mbr.downlink;
                bearer_qos[i][j].ul_gbr = qos->gbr.uplink;
                bearer_qos[i][j].dl_gbr = qos->gbr.downlink;
            }
            bc->bearer_level_qos.presence = 1;
            ogs_gtp2_build_bearer_qos(&bc->bearer_level_qos,
                    &bearer_qos[i][j], bearer_qos_buf[i][j],
                    S10_BEARER_QOS_BUF_LEN);

            /* TFT of a dedicated bearer (the packet filters of the call) */
            if (bearer != default_bearer &&
                bearer->tft.data && bearer->tft.len) {
                bc->tft.presence = 1;
                bc->tft.data = bearer->tft.data;
                bc->tft.len = bearer->tft.len;
            }

            j++;
        }

        i++;
    }

    /* E-UTRAN Transparent Container (Source to Target, TS 36.413) */
    memset(&f_container, 0, sizeof(f_container));
    f_container.container_type =
        OGS_GTP2_F_CONTAINER_TYPE_E_UTRAN_TRANSPARENT_CONTAINER;
    f_container.data = (uint8_t *)container;
    f_container.len = container_len;
    req->e_utran_transparent_container.presence = 1;
    size = ogs_gtp2_build_f_container(&req->e_utran_transparent_container,
            &f_container, f_container_buf, sizeof(f_container_buf));
    if (size <= 0) {
        ogs_error("ogs_gtp2_build_f_container() failed");
        return NULL;
    }

    /* Target Identification */
    req->target_identification.presence = 1;
    size = ogs_gtp2_build_target_identification(&req->target_identification,
            target, target_id_buf, sizeof(target_id_buf));
    if (size <= 0) {
        ogs_error("ogs_gtp2_build_target_identification() failed");
        return NULL;
    }

    /* MME/SGSN/AMF UE MM Context (mandatory, TS 29.274 Table 7.3.1-1) */
    fill_mm_context(&mm_ctx, mme_ue);
    len = mme_s10_encode_mm_context(&mm_ctx, mm_ctx_buf, sizeof(mm_ctx_buf));
    if (len <= 0) {
        ogs_error("mme_s10_encode_mm_context() failed");
        return NULL;
    }
    req->mme_sgsn_amf_ue_mm_context.presence = 1;
    req->mme_sgsn_amf_ue_mm_context.data = mm_ctx_buf;
    req->mme_sgsn_amf_ue_mm_context.len = len;

    /* S1-AP Cause */
    req->s1_ap_cause.presence = 1;
    size = ogs_gtp2_build_f_cause(&req->s1_ap_cause,
            s1ap_cause, f_cause_buf, sizeof(f_cause_buf));
    if (size <= 0) {
        ogs_error("ogs_gtp2_build_f_cause() failed");
        return NULL;
    }

    gtp_message.h.type = type;
    return ogs_gtp2_s10_build_msg(&gtp_message);
}

ogs_pkbuf_t *mme_s10_build_forward_relocation_response(
        uint8_t type, uint8_t cause_value)
{
    ogs_gtp2_s10_message_t gtp_message;
    ogs_gtp2_forward_relocation_response_t *rsp =
        &gtp_message.forward_relocation_response;
    ogs_gtp2_cause_t cause;

    ogs_debug("Forward Relocation Response");

    memset(&gtp_message, 0, sizeof(ogs_gtp2_s10_message_t));
    memset(&cause, 0, sizeof(cause));

    /* Cause is the only mandatory IE of a rejection */
    cause.value = cause_value;
    rsp->cause.presence = 1;
    rsp->cause.len = sizeof(cause);
    rsp->cause.data = &cause;

    gtp_message.h.type = type;
    return ogs_gtp2_s10_build_msg(&gtp_message);
}

/*
 * Target MME: positive Forward Relocation Response (TS 23.401 5.5.1.2.2
 * step 7, TS 29.274 Table 7.3.2-1). Sent once the target eNB has
 * acknowledged the Handover Request.
 */
ogs_pkbuf_t *mme_s10_build_forward_relocation_response_accept(
        uint8_t type, mme_ue_t *mme_ue)
{
    int rv, len, i;
    int16_t size;
    ogs_gtp2_s10_message_t gtp_message;
    ogs_gtp2_forward_relocation_response_t *rsp =
        &gtp_message.forward_relocation_response;
    ogs_gtp2_cause_t cause;
    ogs_gtp2_f_teid_t mme_s10_teid;
    ogs_gtp2_f_container_t f_container;
    uint8_t f_container_buf[OGS_MAX_SDU_LEN];
    ogs_gtp2_f_cause_t f_cause;
    uint8_t f_cause_buf[S10_F_CAUSE_BUF_LEN];
    mme_sess_t *sess = NULL;
    mme_bearer_t *bearer = NULL;
    ogs_gtp2_f_teid_t dl_fwd[OGS_BEARER_PER_UE], ul_fwd[OGS_BEARER_PER_UE];
    int dl_len, ul_len;
    ogs_gtp2_indication_t indication;

    ogs_assert(mme_ue);

    if (!mme_ue->container.buf || !mme_ue->container.size) {
        ogs_error("No Target to Source Transparent Container");
        return NULL;
    }
    if (mme_ue->container.size + 1 > sizeof(f_container_buf)) {
        ogs_error("Transparent container too large [%d]",
                (int)mme_ue->container.size);
        return NULL;
    }

    memset(&gtp_message, 0, sizeof(ogs_gtp2_s10_message_t));

    /* Cause */
    memset(&cause, 0, sizeof(cause));
    cause.value = OGS_GTP2_CAUSE_REQUEST_ACCEPTED;
    rsp->cause.presence = 1;
    rsp->cause.len = sizeof(cause);
    rsp->cause.data = &cause;

    /* Sender F-TEID for Control Plane: our S10 TEID for this UE */
    memset(&mme_s10_teid, 0, sizeof(ogs_gtp2_f_teid_t));
    mme_s10_teid.interface_type = OGS_GTP2_F_TEID_S10_MME_GTP_C;
    mme_s10_teid.teid = htobe32(mme_ue->mme_s11_teid);
    rv = ogs_gtp2_sockaddr_to_f_teid(
            ogs_gtp_self()->gtpc_addr, ogs_gtp_self()->gtpc_addr6,
            &mme_s10_teid, &len);
    if (rv != OGS_OK) {
        ogs_error("No local GTP-C address for the Sender F-TEID");
        return NULL;
    }
    rsp->sender_s_f_teid_for_control_plane.presence = 1;
    rsp->sender_s_f_teid_for_control_plane.data = &mme_s10_teid;
    rsp->sender_s_f_teid_for_control_plane.len = len;

    /*
     * List of Set-up Bearers: the EBIs the target eNB admitted, each with
     * the F-TEIDs the source side forwards data to:
     *   indirect forwarding: target SGW tunnels from step 6a
     *   direct forwarding:   the target eNB's forwarding F-TEIDs
     * Instance 0 carries the DL, instance 1 the UL forwarding F-TEID; the
     * interface type says which node it is.
     */
    i = 0;
    ogs_list_for_each(&mme_ue->sess_list, sess) {
        ogs_list_for_each(&sess->bearer_list, bearer) {
            uint32_t dl_teid = 0, ul_teid = 0;
            ogs_ip_t *dl_ip = NULL, *ul_ip = NULL;
            uint8_t dl_if = 0, ul_if = 0;

            if (!bearer->enb_s1u_teid)
                continue;               /* not admitted */
            if (i >= OGS_BEARER_PER_UE)
                break;
            rsp->list_of_set_up_bearers[i].presence = 1;
            rsp->list_of_set_up_bearers[i].eps_bearer_id.presence = 1;
            rsp->list_of_set_up_bearers[i].eps_bearer_id.u8 = bearer->ebi;

            if (mme_ue->s10.direct_forwarding) {
                dl_teid = bearer->enb_dl_teid; dl_ip = &bearer->enb_dl_ip;
                dl_if = OGS_GTP2_F_TEID_ENODEB_GTP_U_FOR_DL_DATA_FORWARDING;
                ul_teid = bearer->enb_ul_teid; ul_ip = &bearer->enb_ul_ip;
                ul_if = OGS_GTP2_F_TEID_ENODEB_GTP_U_FOR_UL_DATA_FORWARDING;
            } else {
                dl_teid = bearer->sgw_dl_teid; dl_ip = &bearer->sgw_dl_ip;
                dl_if = OGS_GTP2_F_TEID_SGW_GTP_U_FOR_DL_DATA_FORWARDING;
                ul_teid = bearer->sgw_ul_teid; ul_ip = &bearer->sgw_ul_ip;
                ul_if = OGS_GTP2_F_TEID_SGW_GTP_U_FOR_UL_DATA_FORWARDING;
            }

            if (dl_teid) {
                memset(&dl_fwd[i], 0, sizeof(dl_fwd[i]));
                dl_fwd[i].interface_type = dl_if;
                dl_fwd[i].teid = htobe32(dl_teid);
                if (ogs_gtp2_ip_to_f_teid(dl_ip, &dl_fwd[i], &dl_len) ==
                        OGS_OK) {
                    rsp->list_of_set_up_bearers[i].
                        s1_u_enodeb_f_teid.presence = 1;
                    rsp->list_of_set_up_bearers[i].
                        s1_u_enodeb_f_teid.data = &dl_fwd[i];
                    rsp->list_of_set_up_bearers[i].
                        s1_u_enodeb_f_teid.len = dl_len;
                }
            }
            if (ul_teid) {
                memset(&ul_fwd[i], 0, sizeof(ul_fwd[i]));
                ul_fwd[i].interface_type = ul_if;
                ul_fwd[i].teid = htobe32(ul_teid);
                if (ogs_gtp2_ip_to_f_teid(ul_ip, &ul_fwd[i], &ul_len) ==
                        OGS_OK) {
                    rsp->list_of_set_up_bearers[i].
                        s4_u_sgsn_f_teid.presence = 1;
                    rsp->list_of_set_up_bearers[i].
                        s4_u_sgsn_f_teid.data = &ul_fwd[i];
                    rsp->list_of_set_up_bearers[i].
                        s4_u_sgsn_f_teid.len = ul_len;
                }
            }
            i++;
        }
    }

    /*
     * Indication: SGW Change Indication (TS 29.274 8.12, Table 7.3.2-1),
     * set to 1 since this MME selected a new SGW (step 4). It tells the
     * source MME to delete its sessions on the old SGW after the handover.
     */
    memset(&indication, 0, sizeof(indication));
    indication.sgw_change_indication = 1;
    rsp->indication_flags.presence = 1;
    rsp->indication_flags.data = &indication;
    rsp->indication_flags.len = sizeof(indication);

    /* S1-AP Cause: echoed back */
    memset(&f_cause, 0, sizeof(f_cause));
    f_cause = mme_ue->s10.s1ap_cause;
    rsp->s1_ap_cause.presence = 1;
    size = ogs_gtp2_build_f_cause(&rsp->s1_ap_cause,
            &f_cause, f_cause_buf, sizeof(f_cause_buf));
    if (size <= 0) {
        ogs_error("ogs_gtp2_build_f_cause() failed");
        return NULL;
    }

    /* E-UTRAN Transparent Container (Target to Source) */
    memset(&f_container, 0, sizeof(f_container));
    f_container.container_type =
        OGS_GTP2_F_CONTAINER_TYPE_E_UTRAN_TRANSPARENT_CONTAINER;
    f_container.data = mme_ue->container.buf;
    f_container.len = mme_ue->container.size;
    rsp->e_utran_transparent_container.presence = 1;
    size = ogs_gtp2_build_f_container(&rsp->e_utran_transparent_container,
            &f_container, f_container_buf, sizeof(f_container_buf));
    if (size <= 0) {
        ogs_error("ogs_gtp2_build_f_container() failed");
        return NULL;
    }

    gtp_message.h.type = type;
    return ogs_gtp2_s10_build_msg(&gtp_message);
}

/*
 * Source MME -> target MME, TS 23.401 5.5.1.2.2 step 10 / TS 29.274 7.3.5:
 * the eNB Status Transfer Transparent Container (TS 36.413, APER encoded)
 * in an E-UTRAN Transparent Container F-Container.
 */
ogs_pkbuf_t *mme_s10_build_forward_access_context_notification(
        uint8_t type, const uint8_t *container, int container_len)
{
    int16_t size;
    ogs_gtp2_s10_message_t gtp_message;
    ogs_gtp2_forward_access_context_notification_t *req =
        &gtp_message.forward_access_context_notification;
    ogs_gtp2_f_container_t f_container;
    uint8_t f_container_buf[OGS_MAX_SDU_LEN];

    ogs_assert(container);

    if (container_len <= 0 || container_len + 1 > sizeof(f_container_buf)) {
        ogs_error("Invalid eNB Status Transfer container length [%d]",
                container_len);
        return NULL;
    }

    memset(&gtp_message, 0, sizeof(ogs_gtp2_s10_message_t));

    memset(&f_container, 0, sizeof(f_container));
    f_container.container_type =
        OGS_GTP2_F_CONTAINER_TYPE_E_UTRAN_TRANSPARENT_CONTAINER;
    f_container.data = (uint8_t *)container;
    f_container.len = container_len;
    req->e_utran_transparent_container.presence = 1;
    size = ogs_gtp2_build_f_container(&req->e_utran_transparent_container,
            &f_container, f_container_buf, sizeof(f_container_buf));
    if (size <= 0) {
        ogs_error("ogs_gtp2_build_f_container() failed");
        return NULL;
    }

    gtp_message.h.type = type;
    return ogs_gtp2_s10_build_msg(&gtp_message);
}

ogs_pkbuf_t *mme_s10_build_forward_access_context_acknowledge(
        uint8_t type, uint8_t cause_value)
{
    ogs_gtp2_s10_message_t gtp_message;
    ogs_gtp2_forward_access_context_acknowledge_t *rsp =
        &gtp_message.forward_access_context_acknowledge;
    ogs_gtp2_cause_t cause;

    memset(&gtp_message, 0, sizeof(ogs_gtp2_s10_message_t));

    memset(&cause, 0, sizeof(cause));
    cause.value = cause_value;
    rsp->cause.presence = 1;
    rsp->cause.len = sizeof(cause);
    rsp->cause.data = &cause;

    gtp_message.h.type = type;
    return ogs_gtp2_s10_build_msg(&gtp_message);
}

/* Target MME -> source MME, step 14 (TS 29.274 7.3.3): no mandatory IE */
ogs_pkbuf_t *mme_s10_build_forward_relocation_complete_notification(
        uint8_t type)
{
    ogs_gtp2_s10_message_t gtp_message;
    ogs_gtp2_forward_relocation_complete_notification_t *req =
        &gtp_message.forward_relocation_complete_notification;
    ogs_gtp2_indication_t indication;

    memset(&gtp_message, 0, sizeof(ogs_gtp2_s10_message_t));

    /*
     * Indication is the message's only (optional) IE; the TLV encoder
     * cannot build a message without any IE, so send it with no flag set.
     */
    memset(&indication, 0, sizeof(indication));
    req->indication_flags.presence = 1;
    req->indication_flags.data = &indication;
    req->indication_flags.len = sizeof(indication);

    gtp_message.h.type = type;
    return ogs_gtp2_s10_build_msg(&gtp_message);
}

ogs_pkbuf_t *mme_s10_build_forward_relocation_complete_acknowledge(
        uint8_t type, uint8_t cause_value)
{
    ogs_gtp2_s10_message_t gtp_message;
    ogs_gtp2_forward_relocation_complete_acknowledge_t *rsp =
        &gtp_message.forward_relocation_complete_acknowledge;
    ogs_gtp2_cause_t cause;

    memset(&gtp_message, 0, sizeof(ogs_gtp2_s10_message_t));

    memset(&cause, 0, sizeof(cause));
    cause.value = cause_value;
    rsp->cause.presence = 1;
    rsp->cause.len = sizeof(cause);
    rsp->cause.data = &cause;

    gtp_message.h.type = type;
    return ogs_gtp2_s10_build_msg(&gtp_message);
}

/*
 * Source MME -> target MME: the source eNB cancelled the handover
 * (TS 23.401 5.5.2.5, TS 29.274 7.3.16). The UE is identified by IMSI,
 * since the target's TEID may not be known yet.
 */
ogs_pkbuf_t *mme_s10_build_relocation_cancel_request(
        uint8_t type, mme_ue_t *mme_ue)
{
    ogs_gtp2_s10_message_t gtp_message;
    ogs_gtp2_relocation_cancel_request_t *req =
        &gtp_message.relocation_cancel_request;

    ogs_assert(mme_ue);

    memset(&gtp_message, 0, sizeof(ogs_gtp2_s10_message_t));

    req->imsi.presence = 1;
    req->imsi.data = mme_ue->imsi;
    req->imsi.len = mme_ue->imsi_len;

    gtp_message.h.type = type;
    return ogs_gtp2_s10_build_msg(&gtp_message);
}

ogs_pkbuf_t *mme_s10_build_relocation_cancel_response(
        uint8_t type, uint8_t cause_value)
{
    ogs_gtp2_s10_message_t gtp_message;
    ogs_gtp2_relocation_cancel_response_t *rsp =
        &gtp_message.relocation_cancel_response;
    ogs_gtp2_cause_t cause;

    memset(&gtp_message, 0, sizeof(ogs_gtp2_s10_message_t));

    memset(&cause, 0, sizeof(cause));
    cause.value = cause_value;
    rsp->cause.presence = 1;
    rsp->cause.len = sizeof(cause);
    rsp->cause.data = &cause;

    gtp_message.h.type = type;
    return ogs_gtp2_s10_build_msg(&gtp_message);
}

/*
 * Target MME, step 4: Create Session Request to the target SGW for a PDN
 * connection relocated over S10. A copy of
 * mme_s11_build_create_session_request() with the S10 contents:
 * - the bearers keep their PGW S5/S8-U F-TEID, and Operation Indication
 *   stays 0, so the target SGW-C does not signal on S5 yet;
 * - a dedicated bearer (e.g. QCI 1 of a VoLTE call) has its own QoS/TFT.
 */
ogs_pkbuf_t *mme_s10_build_create_session_request(uint8_t type, mme_sess_t *sess)
{
    const int create_action = OGS_GTP_CREATE_IN_S10_HANDOVER;
    int rv;
    ogs_session_t *session = NULL;
    mme_ue_t *mme_ue = NULL;
    sgw_ue_t *sgw_ue = NULL;
    mme_bearer_t *bearer = NULL;
    ogs_gtp2_message_t gtp_message;
    ogs_gtp2_create_session_request_t *req =
        &gtp_message.create_session_request;

    ogs_gtp2_uli_t uli;
    char uli_buf[OGS_GTP2_MAX_ULI_LEN];
    ogs_gtp2_f_teid_t mme_s11_teid, pgw_s5c_teid;
    int len;
    ogs_gtp2_f_teid_t enb_s1u_teid[OGS_BEARER_PER_UE];
    int enb_s1u_len[OGS_BEARER_PER_UE];
    ogs_gtp2_f_teid_t pgw_s5u_teid[OGS_BEARER_PER_UE];
    int pgw_s5u_len[OGS_BEARER_PER_UE];
    ogs_gtp2_ambr_t ambr;
    ogs_gtp2_bearer_qos_t bearer_qos;
    char bearer_qos_buf[OGS_BEARER_PER_UE][GTP2_BEARER_QOS_LEN];
    ogs_gtp2_ue_timezone_t ue_timezone;
    struct timeval now;
    struct tm time_exp;
    char apn[OGS_MAX_APN_LEN+1];

    ogs_gtp2_indication_t indication;

    ogs_assert(sess);
    session = sess->session;
    ogs_assert(session);
    ogs_assert(session->name);
    mme_ue = mme_ue_find_by_id(sess->mme_ue_id);
    ogs_assert(mme_ue);
    sgw_ue = sgw_ue_find_by_id(mme_ue->sgw_ue_id);
    ogs_assert(sgw_ue);

    if (create_action == OGS_GTP_CREATE_IN_PATH_SWITCH_REQUEST) {
        sgw_ue = sgw_ue_find_by_id(sgw_ue->target_ue_id);
        ogs_assert(sgw_ue);
    }

    ogs_debug("Create Session Request");
    ogs_debug("    MME_S11_TEID[%d] SGW_S11_TEID[%d]",
            mme_ue->mme_s11_teid, sgw_ue->sgw_s11_teid);
    memset(&gtp_message, 0, sizeof(ogs_gtp2_message_t));

    ogs_assert(mme_ue->imsi_len);
    req->imsi.presence = 1;
    req->imsi.data = mme_ue->imsi;
    req->imsi.len = mme_ue->imsi_len;

    if (mme_ue->imeisv_len) {
        req->me_identity.presence = 1;
        req->me_identity.data = mme_ue->imeisv;
        req->me_identity.len = mme_ue->imeisv_len;
    }

    if (mme_ue->msisdn_len) {
        req->msisdn.presence = 1;
        req->msisdn.data = mme_ue->msisdn;
        req->msisdn.len = mme_ue->msisdn_len;
    }

    memset(&uli, 0, sizeof(ogs_gtp2_uli_t));
    uli.flags.e_cgi = 1;
    uli.flags.tai = 1;
    ogs_nas_from_plmn_id(&uli.tai.nas_plmn_id, &mme_ue->tai.plmn_id);
    uli.tai.tac = mme_ue->tai.tac;
    ogs_nas_from_plmn_id(&uli.e_cgi.nas_plmn_id, &mme_ue->e_cgi.plmn_id);
    uli.e_cgi.cell_id = mme_ue->e_cgi.cell_id;
    req->user_location_information.presence = 1;
    ogs_gtp2_build_uli(&req->user_location_information, &uli,
            uli_buf, OGS_GTP2_MAX_ULI_LEN);

    req->serving_network.presence = 1;
    req->serving_network.data = &uli.tai.nas_plmn_id;
    req->serving_network.len = sizeof(uli.tai.nas_plmn_id);

    req->rat_type.presence = 1;
    req->rat_type.u8 = OGS_GTP2_RAT_TYPE_EUTRAN;

    memset(&mme_s11_teid, 0, sizeof(ogs_gtp2_f_teid_t));
    mme_s11_teid.interface_type = OGS_GTP2_F_TEID_S11_MME_GTP_C;
    mme_s11_teid.teid = htobe32(mme_ue->mme_s11_teid);
    rv = ogs_gtp2_sockaddr_to_f_teid(
            ogs_gtp_self()->gtpc_addr, ogs_gtp_self()->gtpc_addr6,
            &mme_s11_teid, &len);
    ogs_assert(rv == OGS_OK);
    req->sender_f_teid_for_control_plane.presence = 1;
    req->sender_f_teid_for_control_plane.data = &mme_s11_teid;
    req->sender_f_teid_for_control_plane.len = len;

    memset(&pgw_s5c_teid, 0, sizeof(ogs_gtp2_f_teid_t));
    pgw_s5c_teid.interface_type = OGS_GTP2_F_TEID_S5_S8_PGW_GTP_C;
    pgw_s5c_teid.teid = htobe32(sess->pgw_s5c_teid);
    if (session->smf_ip.ipv4 || session->smf_ip.ipv6) {
        pgw_s5c_teid.ipv4 = session->smf_ip.ipv4;
        pgw_s5c_teid.ipv6 = session->smf_ip.ipv6;
        if (pgw_s5c_teid.ipv4 && pgw_s5c_teid.ipv6) {
            pgw_s5c_teid.both.addr = session->smf_ip.addr;
            memcpy(pgw_s5c_teid.both.addr6, session->smf_ip.addr6,
                    sizeof session->smf_ip.addr6);
            req->pgw_s5_s8_address_for_control_plane_or_pmip.len =
                OGS_GTP2_F_TEID_IPV4V6_LEN;
        } else if (pgw_s5c_teid.ipv4) {
            pgw_s5c_teid.addr = session->smf_ip.addr;
            req->pgw_s5_s8_address_for_control_plane_or_pmip.len =
                OGS_GTP2_F_TEID_IPV4_LEN;
        } else if (pgw_s5c_teid.ipv6) {
            memcpy(pgw_s5c_teid.addr6, session->smf_ip.addr6,
                    sizeof session->smf_ip.addr6);
            req->pgw_s5_s8_address_for_control_plane_or_pmip.len =
                OGS_GTP2_F_TEID_IPV6_LEN;
        }
        req->pgw_s5_s8_address_for_control_plane_or_pmip.presence = 1;
        req->pgw_s5_s8_address_for_control_plane_or_pmip.data =
            &pgw_s5c_teid;
    } else {
        ogs_sockaddr_t *pgw_addr = NULL;
        ogs_sockaddr_t *pgw_addr6 = NULL;

        pgw_addr = mme_pgw_addr_find_by_apn_enb(
                &mme_self()->pgw_list, AF_INET, sess);
        pgw_addr6 = mme_pgw_addr_find_by_apn_enb(
                &mme_self()->pgw_list, AF_INET6, sess);
        if (!pgw_addr && !pgw_addr6) {
            pgw_addr = mme_self()->pgw_addr;
            pgw_addr6 = mme_self()->pgw_addr6;
        }

        rv = ogs_gtp2_sockaddr_to_f_teid(
                pgw_addr, pgw_addr6, &pgw_s5c_teid, &len);
        ogs_assert(rv == OGS_OK);
        req->pgw_s5_s8_address_for_control_plane_or_pmip.presence = 1;
        req->pgw_s5_s8_address_for_control_plane_or_pmip.data = &pgw_s5c_teid;
        req->pgw_s5_s8_address_for_control_plane_or_pmip.len = len;
    }

    len = ogs_fqdn_build(apn, sizeof(apn),
            session->name, strlen(session->name));
    if (len < 0) {
        ogs_error("APN too long [%s]", session->name);
        return NULL;
    }
    req->access_point_name.presence = 1;
    req->access_point_name.len = len;
    req->access_point_name.data = apn;

    req->selection_mode.presence = 1;
    req->selection_mode.u8 =
        OGS_GTP2_SELECTION_MODE_MS_OR_NETWORK_PROVIDED_APN;

    ogs_debug("sess->ue_request_type.type = %d", sess->ue_request_type.type);

    ogs_assert(sess->ue_request_type.type == OGS_NAS_EPS_PDN_TYPE_IPV4 ||
            sess->ue_request_type.type == OGS_NAS_EPS_PDN_TYPE_IPV6 ||
            sess->ue_request_type.type == OGS_NAS_EPS_PDN_TYPE_IPV4V6);

    ogs_debug("create_action %d", create_action);
    ogs_debug("session->session_type = %d", session->session_type);

    /*
     * 3GPP TS 23.401
     * Ch 5.3.3 Tracking Area Update procedures
     *
     * The Tracking Area Update Procedure differs
     * from the Attach Procedure in 5.3.2
     * in the point at which HSS and ULR/ULA are performed.
     *
     * <Attach Procedure>
     * 1. Security-mode complete
     * 2. Update Location Request/Answer
     * 3. Create Session Request/Response
     *
     * <Tracking Area Update Procedure>
     * 1. Security-mode complete
     * 2. Create Session Request/Response
     * 3. Update Location Request/Answer
     *
     * When TAU creates a Create Session Request message,
     * there is no session type information in the Subscriber DB
     * that is received from HSS in the Update Location.
     *
     * Therefore, as shown below, TAU does not reflect the Session Type
     * but creates PDN Type by reflecting the information
     * in the Request Type as it is.
     */
    if (create_action == OGS_GTP_CREATE_IN_TRACKING_AREA_UPDATE) {
        req->pdn_type.u8 = sess->ue_request_type.type;
    } else {
        if (session->session_type == OGS_PDU_SESSION_TYPE_IPV4 ||
            session->session_type == OGS_PDU_SESSION_TYPE_IPV6 ||
            session->session_type == OGS_PDU_SESSION_TYPE_IPV4V6) {
            req->pdn_type.u8 =
                (session->session_type & sess->ue_request_type.type);
            if (req->pdn_type.u8 == 0) {
                ogs_fatal("Cannot derive PDN Type [UE:%d,HSS:%d]",
                    sess->ue_request_type.type, session->session_type);
                ogs_assert_if_reached();
            }
        } else {
            ogs_error("Invalid PDN-TYPE[%d]", session->session_type);
            return NULL;
        }
    }
    req->pdn_type.presence = 1;

    ogs_debug("req->pdn_type.u8 = %d", req->pdn_type.u8);

    memset(&indication, 0, sizeof(ogs_gtp2_indication_t));
    req->indication_flags.presence = 1;
    req->indication_flags.data = &indication;
    req->indication_flags.len = sizeof(ogs_gtp2_indication_t);

    indication.change_reporting_support_indication = 1;
    indication.enb_change_reporting_support_indication = 1;

    if (req->pdn_type.u8 == OGS_PDU_SESSION_TYPE_IPV4V6)
        indication.dual_address_bearer_flag = 1;

    if (sess->ue_request_type.value == OGS_NAS_EPS_REQUEST_TYPE_HANDOVER)
        indication.handover_indication = 1;

    if (create_action == OGS_GTP_CREATE_IN_PATH_SWITCH_REQUEST ||
        create_action == OGS_GTP_CREATE_IN_TRACKING_AREA_UPDATE)
        indication.operation_indication = 1;

    sess->paa.session_type = req->pdn_type.u8;
    ogs_debug("sess->paa.session_type = %d", sess->paa.session_type);
    req->pdn_address_allocation.data = &sess->paa;
    if (req->pdn_type.u8 == OGS_PDU_SESSION_TYPE_IPV4) {
        req->pdn_address_allocation.len = OGS_PAA_IPV4_LEN;
        sess->paa.addr = session->ue_ip.addr;
    } else if (req->pdn_type.u8 == OGS_PDU_SESSION_TYPE_IPV6) {
        req->pdn_address_allocation.len = OGS_PAA_IPV6_LEN;
        memcpy(sess->paa.addr6, session->ue_ip.addr6, OGS_IPV6_LEN);
    } else if (req->pdn_type.u8 == OGS_PDU_SESSION_TYPE_IPV4V6) {
        req->pdn_address_allocation.len = OGS_PAA_IPV4V6_LEN;
        sess->paa.both.addr = session->ue_ip.addr;
        memcpy(sess->paa.both.addr6, session->ue_ip.addr6, OGS_IPV6_LEN);
    } else {
        ogs_error("Invalid PDN-TYPE[%d:%d:%d]", req->pdn_type.u8,
                session->session_type, sess->ue_request_type.type);
        return NULL;
    }
    req->pdn_address_allocation.presence = 1;

    req->maximum_apn_restriction.presence = 1;
    req->maximum_apn_restriction.u8 = OGS_GTP2_APN_NO_RESTRICTION;

    if (session->ambr.uplink || session->ambr.downlink) {
        /*
         * Ch 8.7. Aggregate Maximum Bit Rate(AMBR) in TS 29.274 V15.9.0
         *
         * AMBR is defined in clause 9.9.4.2 of 3GPP TS 24.301 [23],
         * but it shall be encoded as shown in Figure 8.7-1 as
         * Unsigned32 binary integer values in kbps (1000 bits per second).
         */
        memset(&ambr, 0, sizeof(ogs_gtp2_ambr_t));
        ambr.uplink = htobe32(session->ambr.uplink / 1000);
        ambr.downlink = htobe32(session->ambr.downlink / 1000);
        req->aggregate_maximum_bit_rate.presence = 1;
        req->aggregate_maximum_bit_rate.data = &ambr;
        req->aggregate_maximum_bit_rate.len = sizeof(ambr);
    }

    if (sess->ue_epco.length && sess->ue_epco.buffer) {
        req->extended_protocol_configuration_options.presence = 1;
        req->extended_protocol_configuration_options.data =
            sess->ue_epco.buffer;
        req->extended_protocol_configuration_options.len =
            sess->ue_epco.length;
    } else if (sess->ue_pco.length && sess->ue_pco.buffer) {
        req->protocol_configuration_options.presence = 1;
        req->protocol_configuration_options.data = sess->ue_pco.buffer;
        req->protocol_configuration_options.len = sess->ue_pco.length;
    }

    int i = 0;
    ogs_list_for_each(&sess->bearer_list, bearer) {
        ogs_assert(i < OGS_BEARER_PER_UE);

        /* Bearer Context : EBI */
        req->bearer_contexts_to_be_created[i].presence = 1;
        req->bearer_contexts_to_be_created[i].eps_bearer_id.presence = 1;
        req->bearer_contexts_to_be_created[i].eps_bearer_id.u8 = bearer->ebi;

        if (create_action == OGS_GTP_CREATE_IN_PATH_SWITCH_REQUEST) {

            /* Data Plane(DL) : ENB-S1U */
            memset(&enb_s1u_teid[i], 0, sizeof(ogs_gtp2_f_teid_t));
            enb_s1u_teid[i].interface_type = OGS_GTP2_F_TEID_S1_U_ENODEB_GTP_U;
            enb_s1u_teid[i].teid = htobe32(bearer->enb_s1u_teid);
            ogs_assert(OGS_OK == ogs_gtp2_ip_to_f_teid(
                &bearer->enb_s1u_ip, &enb_s1u_teid[i], &enb_s1u_len[i]));
            req->bearer_contexts_to_be_created[i].s1_u_enodeb_f_teid.
                presence = 1;
            req->bearer_contexts_to_be_created[i].s1_u_enodeb_f_teid.data =
                &enb_s1u_teid[i];
            req->bearer_contexts_to_be_created[i].s1_u_enodeb_f_teid.len =
                enb_s1u_len[i];
        }

        if (create_action == OGS_GTP_CREATE_IN_PATH_SWITCH_REQUEST ||
            create_action == OGS_GTP_CREATE_IN_TRACKING_AREA_UPDATE ||
            /*
             * S1 handover with SGW relocation (TS 23.401 5.5.1.2.2 step 4):
             * the bearer keeps its PGW S5/S8-U F-TEID. Operation Indication
             * stays 0, so the target SGW-C does not signal on S5 yet.
             */
            create_action == OGS_GTP_CREATE_IN_S10_HANDOVER) {

            /* Data Plane(DL) : PGW-S5U */
            memset(&pgw_s5u_teid[i], 0, sizeof(ogs_gtp2_f_teid_t));
            pgw_s5u_teid[i].interface_type = OGS_GTP2_F_TEID_S5_S8_PGW_GTP_U;
            pgw_s5u_teid[i].teid = htobe32(bearer->pgw_s5u_teid);
            ogs_assert(OGS_OK == ogs_gtp2_ip_to_f_teid(
                &bearer->pgw_s5u_ip, &pgw_s5u_teid[i], &pgw_s5u_len[i]));
            req->bearer_contexts_to_be_created[i].s5_s8_u_sgw_f_teid.
                presence = 1;
            req->bearer_contexts_to_be_created[i].s5_s8_u_sgw_f_teid.data =
                &pgw_s5u_teid[i];
            req->bearer_contexts_to_be_created[i].s5_s8_u_sgw_f_teid.len =
                pgw_s5u_len[i];
        }

        memset(&bearer_qos, 0, sizeof(bearer_qos));
        if (create_action == OGS_GTP_CREATE_IN_S10_HANDOVER &&
            bearer != mme_default_bearer_in_sess(sess)) {
            /*
             * Dedicated bearer relocated over S10 (e.g. QCI 1 of a VoLTE
             * call): its own QoS and TFT, not the session's.
             */
            bearer_qos.qci = bearer->qos.index;
            bearer_qos.priority_level = bearer->qos.arp.priority_level;
            bearer_qos.pre_emption_capability =
                bearer->qos.arp.pre_emption_capability;
            bearer_qos.pre_emption_vulnerability =
                bearer->qos.arp.pre_emption_vulnerability;
            bearer_qos.ul_mbr = bearer->qos.mbr.uplink;
            bearer_qos.dl_mbr = bearer->qos.mbr.downlink;
            bearer_qos.ul_gbr = bearer->qos.gbr.uplink;
            bearer_qos.dl_gbr = bearer->qos.gbr.downlink;
            if (bearer->tft.data && bearer->tft.len) {
                req->bearer_contexts_to_be_created[i].tft.presence = 1;
                req->bearer_contexts_to_be_created[i].tft.data =
                    bearer->tft.data;
                req->bearer_contexts_to_be_created[i].tft.len =
                    bearer->tft.len;
            }
        } else {
            bearer_qos.qci = session->qos.index;
            bearer_qos.priority_level = session->qos.arp.priority_level;
            bearer_qos.pre_emption_capability =
                session->qos.arp.pre_emption_capability;
            bearer_qos.pre_emption_vulnerability =
                session->qos.arp.pre_emption_vulnerability;
        }
        req->bearer_contexts_to_be_created[i].bearer_level_qos.presence = 1;
        ogs_gtp2_build_bearer_qos(
                &req->bearer_contexts_to_be_created[i].bearer_level_qos,
                &bearer_qos, bearer_qos_buf[i], GTP2_BEARER_QOS_LEN);

        i++;
    }

    /* UE Time Zone */
    memset(&ue_timezone, 0, sizeof(ue_timezone));
    ogs_gettimeofday(&now);
    ogs_localtime(now.tv_sec, &time_exp);
    if (time_exp.tm_gmtoff >= 0) {
        ue_timezone.timezone = OGS_GTP2_TIME_TO_BCD(time_exp.tm_gmtoff / 900);
    } else {
        ue_timezone.timezone =
            OGS_GTP2_TIME_TO_BCD((-time_exp.tm_gmtoff) / 900);
        ue_timezone.timezone |= 0x08;
    }
    /* quarters of an hour */
    ue_timezone.daylight_saving_time =
        OGS_GTP2_UE_TIME_ZONE_NO_ADJUSTMENT_FOR_DAYLIGHT_SAVING_TIME;
    req->ue_time_zone.presence = 1;
    req->ue_time_zone.data = &ue_timezone;
    req->ue_time_zone.len = sizeof(ue_timezone);

    if (session->charging_characteristics_presence == true) {
        req->charging_characteristics.presence = 1;
        req->charging_characteristics.data = session->charging_characteristics;
        req->charging_characteristics.len = OGS_CHRGCHARS_LEN;
    } else if (mme_ue->charging_characteristics_presence == true) {
        req->charging_characteristics.presence = 1;
        req->charging_characteristics.data = mme_ue->charging_characteristics;
        req->charging_characteristics.len = OGS_CHRGCHARS_LEN;
    }

    gtp_message.h.type = type;
    return ogs_gtp2_build_msg(&gtp_message);
}


/*
 * Target MME, step 5: Handover Request to the target eNB. A copy of
 * s1ap_build_handover_request() that also carries the Handover
 * Restriction List and the GUMMEI of this MME (TS 36.413 9.1.5.4), as
 * other MMEs send them; some eNBs rely on them after the handover.
 */
ogs_pkbuf_t *mme_s10_build_handover_request(
    enb_ue_t *target_ue, S1AP_HandoverType_t *handovertype, S1AP_Cause_t *cause,
    S1AP_Source_ToTarget_TransparentContainer_t
        *source_totarget_transparentContainer)
{
    int rv;

    S1AP_S1AP_PDU_t pdu;
    S1AP_InitiatingMessage_t *initiatingMessage = NULL;
    S1AP_HandoverRequest_t *HandoverRequest = NULL;

    S1AP_HandoverRequestIEs_t *ie = NULL;
    S1AP_MME_UE_S1AP_ID_t *MME_UE_S1AP_ID = NULL;
    S1AP_HandoverType_t *HandoverType = NULL;
    S1AP_Cause_t *Cause = NULL;
    S1AP_UEAggregateMaximumBitrate_t *UEAggregateMaximumBitrate = NULL;
    struct S1AP_E_RABToBeSetupListHOReq *E_RABToBeSetupListHOReq = NULL;
    S1AP_Source_ToTarget_TransparentContainer_t
        *Source_ToTarget_TransparentContainer = NULL;
    S1AP_UESecurityCapabilities_t *UESecurityCapabilities = NULL;
    S1AP_SecurityContext_t *SecurityContext = NULL;
    S1AP_HandoverRestrictionList_t *HandoverRestrictionList = NULL;
    S1AP_GUMMEI_t *GUMMEI = NULL;
    S1AP_Masked_IMEISV_t *Masked_IMEISV = NULL;

    mme_ue_t *mme_ue = NULL;
    mme_sess_t *sess = NULL;
    mme_bearer_t *bearer = NULL;

    ogs_assert(handovertype);
    ogs_assert(cause);
    ogs_assert(source_totarget_transparentContainer);

    ogs_assert(target_ue);
    mme_ue = mme_ue_find_by_id(target_ue->mme_ue_id);
    ogs_assert(mme_ue);

    ogs_debug("HandoverRequest");

    memset(&pdu, 0, sizeof (S1AP_S1AP_PDU_t));
    pdu.present = S1AP_S1AP_PDU_PR_initiatingMessage;
    pdu.choice.initiatingMessage =
        CALLOC(1, sizeof(*initiatingMessage));

    initiatingMessage = pdu.choice.initiatingMessage;
    ogs_assert(initiatingMessage);
    initiatingMessage->procedureCode =
        S1AP_ProcedureCode_id_HandoverResourceAllocation;
    initiatingMessage->criticality = S1AP_Criticality_reject;
    initiatingMessage->value.present =
        S1AP_InitiatingMessage__value_PR_HandoverRequest;

    initiatingMessage->value.choice.HandoverRequest =
        CALLOC(1, sizeof(*HandoverRequest));
    HandoverRequest = initiatingMessage->value.choice.HandoverRequest;
    ogs_assert(HandoverRequest);

    HandoverRequest->protocolIEs =
        ogs_asn_calloc_protocol_ies(&asn_DEF_S1AP_HandoverRequest);
    ogs_assert(HandoverRequest->protocolIEs);

    ie = CALLOC(1, sizeof(*ie));
    ogs_assert(ie);
    ASN_SEQUENCE_ADD(HandoverRequest->protocolIEs, ie);

    ie->id = S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID;
    ie->criticality = S1AP_Criticality_reject;
    ie->value.present = S1AP_HandoverRequestIEs__value_PR_MME_UE_S1AP_ID;

    ie->value.choice.MME_UE_S1AP_ID = CALLOC(1, sizeof(*MME_UE_S1AP_ID));
    MME_UE_S1AP_ID = ie->value.choice.MME_UE_S1AP_ID;
    ogs_assert(MME_UE_S1AP_ID);

    ie = CALLOC(1, sizeof(*ie));
    ogs_assert(ie);
    ASN_SEQUENCE_ADD(HandoverRequest->protocolIEs, ie);

    ie->id = S1AP_ProtocolIE_ID_id_HandoverType;
    ie->criticality = S1AP_Criticality_reject;
    ie->value.present = S1AP_HandoverRequestIEs__value_PR_HandoverType;

    ie->value.choice.HandoverType = CALLOC(1, sizeof(*HandoverType));
    HandoverType = ie->value.choice.HandoverType;
    ogs_assert(HandoverType);

    ie = CALLOC(1, sizeof(*ie));
    ogs_assert(ie);
    ASN_SEQUENCE_ADD(HandoverRequest->protocolIEs, ie);

    ie->id = S1AP_ProtocolIE_ID_id_Cause;
    ie->criticality = S1AP_Criticality_ignore;
    ie->value.present = S1AP_HandoverRequestIEs__value_PR_Cause;

    ie->value.choice.Cause =
        CALLOC(1, sizeof(*Cause));
    Cause = ie->value.choice.Cause;
    ogs_assert(Cause);

    ie = CALLOC(1, sizeof(*ie));
    ogs_assert(ie);
    ASN_SEQUENCE_ADD(HandoverRequest->protocolIEs, ie);

    ie->id = S1AP_ProtocolIE_ID_id_uEaggregateMaximumBitrate;
    ie->criticality = S1AP_Criticality_reject;
    ie->value.present =
        S1AP_HandoverRequestIEs__value_PR_UEAggregateMaximumBitrate;

    ie->value.choice.UEAggregateMaximumBitrate =
        CALLOC(1, sizeof(*UEAggregateMaximumBitrate));
    UEAggregateMaximumBitrate = ie->value.choice.UEAggregateMaximumBitrate;
    ogs_assert(UEAggregateMaximumBitrate);

    ie = CALLOC(1, sizeof(*ie));
    ogs_assert(ie);
    ASN_SEQUENCE_ADD(HandoverRequest->protocolIEs, ie);

    ie->id = S1AP_ProtocolIE_ID_id_E_RABToBeSetupListHOReq;
    ie->criticality = S1AP_Criticality_reject;
    ie->value.present =
        S1AP_HandoverRequestIEs__value_PR_E_RABToBeSetupListHOReq;

    ie->value.choice.E_RABToBeSetupListHOReq =
        ogs_asn_calloc_constructed(&asn_DEF_S1AP_E_RABToBeSetupListHOReq);

    ogs_assert(ie->value.choice.E_RABToBeSetupListHOReq);
    E_RABToBeSetupListHOReq = ie->value.choice.E_RABToBeSetupListHOReq;

    ie = CALLOC(1, sizeof(*ie));
    ogs_assert(ie);
    ASN_SEQUENCE_ADD(HandoverRequest->protocolIEs, ie);

    ie->id = S1AP_ProtocolIE_ID_id_Source_ToTarget_TransparentContainer;
    ie->criticality = S1AP_Criticality_reject;
    ie->value.present =
        S1AP_HandoverRequestIEs__value_PR_Source_ToTarget_TransparentContainer;

    ie->value.choice.Source_ToTarget_TransparentContainer =
        CALLOC(1, sizeof(*Source_ToTarget_TransparentContainer));
    Source_ToTarget_TransparentContainer =
        ie->value.choice.Source_ToTarget_TransparentContainer;
    ogs_assert(Source_ToTarget_TransparentContainer);

    ie = CALLOC(1, sizeof(*ie));
    ogs_assert(ie);
    ASN_SEQUENCE_ADD(HandoverRequest->protocolIEs, ie);

    ie->id = S1AP_ProtocolIE_ID_id_UESecurityCapabilities;
    ie->criticality = S1AP_Criticality_reject;
    ie->value.present =
        S1AP_HandoverRequestIEs__value_PR_UESecurityCapabilities;

    ie->value.choice.UESecurityCapabilities =
        CALLOC(1, sizeof(*UESecurityCapabilities));
    UESecurityCapabilities = ie->value.choice.UESecurityCapabilities;
    ogs_assert(UESecurityCapabilities);

    /*
     * Handover Restriction List (TS 36.413 9.1.5.4): the serving PLMN, as
     * other MMEs send it. Some eNBs rely on it after the handover.
     */
    ie = CALLOC(1, sizeof(*ie));
    ogs_assert(ie);
    ASN_SEQUENCE_ADD(HandoverRequest->protocolIEs, ie);

    ie->id = S1AP_ProtocolIE_ID_id_HandoverRestrictionList;
    ie->criticality = S1AP_Criticality_ignore;
    ie->value.present =
        S1AP_HandoverRequestIEs__value_PR_HandoverRestrictionList;

    ie->value.choice.HandoverRestrictionList =
        CALLOC(1, sizeof(*HandoverRestrictionList));
    HandoverRestrictionList = ie->value.choice.HandoverRestrictionList;
    ogs_assert(HandoverRestrictionList);

    ie = CALLOC(1, sizeof(*ie));
    ogs_assert(ie);
    ASN_SEQUENCE_ADD(HandoverRequest->protocolIEs, ie);

    ie->id = S1AP_ProtocolIE_ID_id_SecurityContext;
    ie->criticality = S1AP_Criticality_reject;
    ie->value.present = S1AP_HandoverRequestIEs__value_PR_SecurityContext;

    ie->value.choice.SecurityContext =
        CALLOC(1, sizeof(*SecurityContext));
    SecurityContext = ie->value.choice.SecurityContext;
    ogs_assert(SecurityContext);

    /* GUMMEI ID (TS 36.413 9.1.5.4): the MME now serving the UE */
    if (mme_self()->num_of_served_gummei > 0) {
        ie = CALLOC(1, sizeof(*ie));
        ogs_assert(ie);
        ASN_SEQUENCE_ADD(HandoverRequest->protocolIEs, ie);

        ie->id = S1AP_ProtocolIE_ID_id_GUMMEI_ID;
        ie->criticality = S1AP_Criticality_ignore;
        ie->value.present = S1AP_HandoverRequestIEs__value_PR_GUMMEI;

        ie->value.choice.GUMMEI = CALLOC(1, sizeof(*GUMMEI));
        GUMMEI = ie->value.choice.GUMMEI;
        ogs_assert(GUMMEI);
    }

    *MME_UE_S1AP_ID = target_ue->mme_ue_s1ap_id;
    *HandoverType = *handovertype;
    Cause->present = cause->present;
    Cause->choice.radioNetwork = cause->choice.radioNetwork;

    asn_uint642INTEGER(
            &UEAggregateMaximumBitrate->uEaggregateMaximumBitRateUL,
            mme_ue->ambr.uplink);
    asn_uint642INTEGER(
            &UEAggregateMaximumBitrate->uEaggregateMaximumBitRateDL,
            mme_ue->ambr.downlink);

    ogs_list_for_each(&mme_ue->sess_list, sess) {
        ogs_list_for_each(&sess->bearer_list, bearer) {

            S1AP_E_RABToBeSetupItemHOReqIEs_t *item = NULL;
            S1AP_E_RABToBeSetupItemHOReq_t *e_rab = NULL;
            S1AP_GBR_QosInformation_t *gbrQosInformation = NULL;

            if (!OGS_FSM_CHECK(&bearer->sm, esm_state_active)) {
                ogs_warn("No active EPS bearer [%d]", bearer->ebi);
                ogs_warn("    IMSI[%s] NAS-EPS Type[%d] "
                        "ENB_UE_S1AP_ID[%d] MME_UE_S1AP_ID[%d]",
                        mme_ue->imsi_bcd, mme_ue->nas_eps.type,
                        target_ue->enb_ue_s1ap_id, target_ue->mme_ue_s1ap_id);
                continue;
            }

            item = CALLOC(1, sizeof(*item));
            ogs_assert(item);
            ASN_SEQUENCE_ADD(E_RABToBeSetupListHOReq, item);

            item->id = S1AP_ProtocolIE_ID_id_E_RABToBeSetupItemHOReq;
            item->criticality = S1AP_Criticality_reject;
            item->value.present =
            S1AP_E_RABToBeSetupItemHOReqIEs__value_PR_E_RABToBeSetupItemHOReq;

            item->value.choice.E_RABToBeSetupItemHOReq =
                CALLOC(1, sizeof(*e_rab));
            e_rab = item->value.choice.E_RABToBeSetupItemHOReq;
            ogs_assert(e_rab);

            e_rab->e_RAB_ID = bearer->ebi;
            e_rab->e_RABlevelQosParameters =
                CALLOC(1, sizeof(*e_rab->e_RABlevelQosParameters));
            ogs_assert(e_rab->e_RABlevelQosParameters);
            e_rab->e_RABlevelQosParameters->qCI = bearer->qos.index;
            e_rab->e_RABlevelQosParameters->allocationRetentionPriority =
                CALLOC(1, sizeof(*e_rab->e_RABlevelQosParameters->allocationRetentionPriority));
            ogs_assert(e_rab->e_RABlevelQosParameters->allocationRetentionPriority);

            e_rab->e_RABlevelQosParameters->allocationRetentionPriority->
                priorityLevel = bearer->qos.arp.priority_level;
            e_rab->e_RABlevelQosParameters->allocationRetentionPriority->
                pre_emptionCapability =
                    !(bearer->qos.arp.pre_emption_capability);
            e_rab->e_RABlevelQosParameters->allocationRetentionPriority->
                pre_emptionVulnerability =
                    !(bearer->qos.arp.pre_emption_vulnerability);

            if (bearer->qos.mbr.downlink || bearer->qos.mbr.uplink ||
                bearer->qos.gbr.downlink || bearer->qos.gbr.uplink) {
                ogs_assert(bearer->qos.mbr.downlink);
                ogs_assert(bearer->qos.mbr.uplink);
                ogs_assert(bearer->qos.gbr.downlink);
                ogs_assert(bearer->qos.gbr.uplink);
                ogs_assert(bearer->qos.mbr.downlink <= OGS_MAX_BITRATE_S1AP);
                ogs_assert(bearer->qos.mbr.uplink <= OGS_MAX_BITRATE_S1AP);
                ogs_assert(bearer->qos.gbr.downlink <= OGS_MAX_BITRATE_S1AP);
                ogs_assert(bearer->qos.gbr.uplink <= OGS_MAX_BITRATE_S1AP);

                gbrQosInformation =
                        CALLOC(1, sizeof(*gbrQosInformation));
                ogs_assert(gbrQosInformation);
                asn_uint642INTEGER(&gbrQosInformation->e_RAB_MaximumBitrateDL,
                        bearer->qos.mbr.downlink);
                asn_uint642INTEGER(&gbrQosInformation->e_RAB_MaximumBitrateUL,
                        bearer->qos.mbr.uplink);
                asn_uint642INTEGER(&gbrQosInformation->
                        e_RAB_GuaranteedBitrateDL, bearer->qos.gbr.downlink);
                asn_uint642INTEGER(&gbrQosInformation->
                        e_RAB_GuaranteedBitrateUL, bearer->qos.gbr.uplink);
                e_rab->e_RABlevelQosParameters->gbrQosInformation =
                        gbrQosInformation;
            }

            rv = ogs_asn_ip_to_BIT_STRING(
                    &bearer->sgw_s1u_ip, &e_rab->transportLayerAddress);
#if 0
            ogs_assert(rv == OGS_OK);
#else
            if (rv != OGS_OK) {
                ogs_error("s1ap_build_handover_request: failed to encode transportLayerAddress for EBI[%d] (rv=%d). "
                          "This likely means no IPv4/IPv6 address available for SGW-S1U.", bearer->ebi, rv);

				ogs_asn_free(&asn_DEF_S1AP_S1AP_PDU, &pdu);
                return NULL;
            }
#endif
            ogs_asn_uint32_to_OCTET_STRING(
                    bearer->sgw_s1u_teid, &e_rab->gTP_TEID);
            ogs_debug("    SGW-S1U-TEID[%d]", bearer->sgw_s1u_teid);
        }
    }

    if (!OGS_ASN_LIST_COUNT(E_RABToBeSetupListHOReq)) {
        ogs_list_for_each(&mme_ue->sess_list, sess) {
            ogs_error("    APN[%s]",
                    sess->session ? sess->session->name : "Unknown");
            ogs_list_for_each(&sess->bearer_list, bearer) {
                if (OGS_FSM_CHECK(&bearer->sm, esm_state_inactive))
                    ogs_error("    IN-ACTIVE");
                else if (OGS_FSM_CHECK(&bearer->sm, esm_state_active))
                    ogs_error("    ACTIVE");
                else if (OGS_FSM_CHECK(&bearer->sm,
                            esm_state_pdn_will_disconnect))
                    ogs_error("    PDN will disconnect");
                else
                    ogs_error("    OTHER STATE");

                ogs_error("    EBI[%d] QCI[%d] SGW-S1U-TEID[%d]",
                        bearer->ebi, bearer->qos.index, bearer->sgw_s1u_teid);
            }
        }
        ogs_error("Before ogs_s1ap_free()");
        ogs_s1ap_free(&pdu);
        ogs_error("After ogs_s1ap_free()");
        return NULL;
    }

    ogs_s1ap_buffer_to_OCTET_STRING(
            source_totarget_transparentContainer->buf,
            source_totarget_transparentContainer->size,
            Source_ToTarget_TransparentContainer);

    UESecurityCapabilities->encryptionAlgorithms.size = 2;
    UESecurityCapabilities->encryptionAlgorithms.buf =
        CALLOC(UESecurityCapabilities->encryptionAlgorithms.size,
                    sizeof(uint8_t));
    UESecurityCapabilities->encryptionAlgorithms.bits_unused = 0;
    UESecurityCapabilities->encryptionAlgorithms.buf[0] =
        (mme_ue->ue_network_capability.eea << 1);

    UESecurityCapabilities->integrityProtectionAlgorithms.size = 2;
    UESecurityCapabilities->integrityProtectionAlgorithms.buf =
        CALLOC(UESecurityCapabilities->
                        integrityProtectionAlgorithms.size, sizeof(uint8_t));
    UESecurityCapabilities->integrityProtectionAlgorithms.bits_unused = 0;
    UESecurityCapabilities->integrityProtectionAlgorithms.buf[0] =
        (mme_ue->ue_network_capability.eia << 1);

    SecurityContext->nextHopChainingCount = mme_ue->nhcc;
    SecurityContext->nextHopParameter.size = OGS_SHA256_DIGEST_SIZE;
    SecurityContext->nextHopParameter.buf =
        CALLOC(SecurityContext->nextHopParameter.size,
        sizeof(uint8_t));
    SecurityContext->nextHopParameter.bits_unused = 0;
    memcpy(SecurityContext->nextHopParameter.buf,
            mme_ue->nh, SecurityContext->nextHopParameter.size);

    ogs_asn_buffer_to_OCTET_STRING(&mme_ue->tai.plmn_id, OGS_PLMN_ID_LEN,
            &HandoverRestrictionList->servingPLMN);

    if (GUMMEI) {
        served_gummei_t *served = &mme_self()->served_gummei[0];
        ogs_asn_buffer_to_OCTET_STRING(&served->plmn_id[0], OGS_PLMN_ID_LEN,
                &GUMMEI->pLMN_Identity);
        ogs_asn_uint16_to_OCTET_STRING(served->mme_gid[0],
                &GUMMEI->mME_Group_ID);
        ogs_asn_uint8_to_OCTET_STRING(served->mme_code[0], &GUMMEI->mME_Code);
    }

    /* TS23.003 6.2.2 Composition of IMEISV
     *
     * The International Mobile station Equipment Identity and
     * Software Version Number (IMEISV) is composed.
     *
     * TAC(8 digits) - SNR(6 digits) - SVN(2 digits)
     * IMEISV(16 digits) ==> 8bytes
     */
    if (mme_ue->imeisv_len == OGS_MAX_IMEISV_LEN) {
        ie = CALLOC(1, sizeof(*ie));
        ogs_assert(ie);
        ASN_SEQUENCE_ADD(HandoverRequest->protocolIEs, ie);

        ie->id = S1AP_ProtocolIE_ID_id_Masked_IMEISV;
        ie->criticality = S1AP_Criticality_ignore;
        ie->value.present = S1AP_HandoverRequestIEs__value_PR_Masked_IMEISV;

        ie->value.choice.Masked_IMEISV = CALLOC(1, sizeof(*Masked_IMEISV));
        Masked_IMEISV = ie->value.choice.Masked_IMEISV;
        ogs_assert(Masked_IMEISV);

        Masked_IMEISV->size = mme_ue->masked_imeisv_len;
        Masked_IMEISV->buf = CALLOC(Masked_IMEISV->size, sizeof(uint8_t));
        ogs_assert(Masked_IMEISV->buf);
        Masked_IMEISV->bits_unused = 0;
        memcpy(Masked_IMEISV->buf, mme_ue->masked_imeisv, Masked_IMEISV->size);
    }

    return ogs_s1ap_encode(&pdu);
}


/*
 * GUTI Reallocation Command (TS 24.301 5.4.1): a GUTI of this MME, e.g.
 * after an inter-MME S1 handover within the same tracking area, where the
 * UE performs no TAU and would otherwise keep the source MME's GUTI.
 */
ogs_pkbuf_t *mme_s10_build_guti_reallocation_command(mme_ue_t *mme_ue)
{
    int served_tai_index;
    ogs_nas_eps_message_t message;
    ogs_nas_eps_guti_reallocation_command_t *cmd =
        &message.emm.guti_reallocation_command;
    ogs_nas_eps_mobile_identity_t *nas_guti = &cmd->guti;

    ogs_assert(mme_ue);
    if (!MME_NEXT_GUTI_IS_AVAILABLE(mme_ue)) {
        ogs_error("[%s] No GUTI allocated", mme_ue->imsi_bcd);
        return NULL;
    }

    memset(&message, 0, sizeof(message));
    message.h.security_header_type =
        OGS_NAS_SECURITY_HEADER_INTEGRITY_PROTECTED_AND_CIPHERED;
    message.h.protocol_discriminator = OGS_NAS_PROTOCOL_DISCRIMINATOR_EMM;
    message.emm.h.protocol_discriminator = OGS_NAS_PROTOCOL_DISCRIMINATOR_EMM;
    message.emm.h.message_type = OGS_NAS_EPS_GUTI_REALLOCATION_COMMAND;

    nas_guti->length = sizeof(ogs_nas_eps_mobile_identity_guti_t);
    nas_guti->guti.odd_even = OGS_NAS_MOBILE_IDENTITY_EVEN;
    nas_guti->guti.type = OGS_NAS_EPS_MOBILE_IDENTITY_GUTI;
    nas_guti->guti.nas_plmn_id = mme_ue->next.guti.nas_plmn_id;
    nas_guti->guti.mme_gid = mme_ue->next.guti.mme_gid;
    nas_guti->guti.mme_code = mme_ue->next.guti.mme_code;
    nas_guti->guti.m_tmsi = mme_ue->next.guti.m_tmsi;

    /* TAI list of this MME for the UE's tracking area */
    served_tai_index = mme_find_served_tai(&mme_ue->tai);
    if (served_tai_index >= 0 &&
        served_tai_index < OGS_MAX_NUM_OF_SUPPORTED_TA &&
        ogs_nas_tai_list_build(&cmd->tai_list,
            &mme_self()->served_tai[served_tai_index].list0,
            &mme_self()->served_tai[served_tai_index].list1,
            &mme_self()->served_tai[served_tai_index].list2) == OGS_OK)
        cmd->presencemask |=
            OGS_NAS_EPS_GUTI_REALLOCATION_COMMAND_TAI_LIST_PRESENT;

    return nas_eps_security_encode(mme_ue, &message);
}
