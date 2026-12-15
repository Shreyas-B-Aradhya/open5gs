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
 * S10 events, called from mme_state_operational() (mme-sm.c):
 *   MME_EVENT_S10_MESSAGE  GTPv2-C message from a configured peer MME
 *   MME_EVENT_S10_TIMER    S10 guard / forwarding timer of a UE
 */

#include "mme-context.h"
#include "mme-event.h"
#include "mme-s11-handler.h"
#include "mme-s10-handler.h"
#include "mme-s10-hook.h"

static void s10_handle_message(mme_event_t *e)
{
    int rv;
    char buf[OGS_ADDRSTRLEN];
    ogs_pkbuf_t *pkbuf = NULL;
    ogs_gtp_node_t *gnode = NULL;
    ogs_gtp_xact_t *xact = NULL;
    ogs_gtp2_header_t *h = NULL;

    pkbuf = e->pkbuf;
    ogs_assert(pkbuf);
    gnode = e->gnode;
    ogs_assert(gnode);

    if (pkbuf->len < OGS_GTPV2C_HEADER_LEN - OGS_GTP2_TEID_LEN) {
        ogs_error("S10: message too short [len:%d]", pkbuf->len);
        ogs_pkbuf_free(pkbuf);
        return;
    }
    h = (ogs_gtp2_header_t *)pkbuf->data;

    if (!ogs_gtp2_s10_is_message_type(h->type)) {
        /* Path management (Echo) uses the common GTPv2-C messages */
        ogs_gtp2_message_t gtp_message;

        if (ogs_gtp2_parse_msg(&gtp_message, pkbuf) != OGS_OK) {
            ogs_error("ogs_gtp2_parse_msg() failed");
            ogs_pkbuf_free(pkbuf);
            return;
        }

        rv = ogs_gtp_xact_receive(gnode, &gtp_message.h, &xact);
        if (rv != OGS_OK) {
            ogs_pkbuf_free(pkbuf);
            return;
        }

        switch (gtp_message.h.type) {
        case OGS_GTP2_ECHO_REQUEST_TYPE:
            ogs_info("S10 Echo Request from peer MME[%s]",
                    OGS_ADDR(&gnode->addr, buf));
            mme_s11_handle_echo_request(xact, &gtp_message.echo_request);
            break;
        case OGS_GTP2_ECHO_RESPONSE_TYPE:
            ogs_info("S10 Echo Response from peer MME[%s]",
                    OGS_ADDR(&gnode->addr, buf));
            mme_s11_handle_echo_response(xact, &gtp_message.echo_response);
            break;
        default:
            ogs_warn("Not implemented(type:%d)", gtp_message.h.type);
            break;
        }
        ogs_pkbuf_free(pkbuf);
        return;
    }

    {
        ogs_gtp2_s10_message_t s10_message;

        if (ogs_gtp2_s10_parse_msg(&s10_message, pkbuf) != OGS_OK) {
            ogs_error("ogs_gtp2_s10_parse_msg() failed");
            ogs_pkbuf_free(pkbuf);
            return;
        }

        rv = ogs_gtp_xact_receive(gnode, &s10_message.h, &xact);
        if (rv != OGS_OK) {
            ogs_pkbuf_free(pkbuf);
            return;
        }

        switch (s10_message.h.type) {
        case OGS_GTP2_FORWARD_RELOCATION_REQUEST_TYPE:
            mme_s10_handle_forward_relocation_request(
                    xact, &s10_message.forward_relocation_request);
            break;
        case OGS_GTP2_FORWARD_RELOCATION_RESPONSE_TYPE:
            mme_s10_handle_forward_relocation_response(
                    xact, &s10_message.forward_relocation_response);
            break;
        case OGS_GTP2_RELOCATION_CANCEL_REQUEST_TYPE:
            mme_s10_handle_relocation_cancel_request(
                    xact, s10_message.h.teid,
                    &s10_message.relocation_cancel_request);
            break;
        case OGS_GTP2_RELOCATION_CANCEL_RESPONSE_TYPE:
            mme_s10_handle_relocation_cancel_response(
                    xact, &s10_message.relocation_cancel_response);
            break;
        case OGS_GTP2_FORWARD_RELOCATION_COMPLETE_NOTIFICATION_TYPE:
            mme_s10_handle_forward_relocation_complete_notification(
                    xact, s10_message.h.teid,
                    &s10_message.forward_relocation_complete_notification);
            break;
        case OGS_GTP2_FORWARD_RELOCATION_COMPLETE_ACKNOWLEDGE_TYPE:
            mme_s10_handle_forward_relocation_complete_acknowledge(
                    xact, &s10_message.forward_relocation_complete_acknowledge);
            break;
        case OGS_GTP2_FORWARD_ACCESS_CONTEXT_NOTIFICATION_TYPE:
            mme_s10_handle_forward_access_context_notification(
                    xact, s10_message.h.teid,
                    &s10_message.forward_access_context_notification);
            break;
        case OGS_GTP2_FORWARD_ACCESS_CONTEXT_ACKNOWLEDGE_TYPE:
            mme_s10_handle_forward_access_context_acknowledge(
                    xact, &s10_message.forward_access_context_acknowledge);
            break;

        /*
         * Not implemented yet. The peer gets no answer and falls back to
         * its own timeout handling, which is the behaviour a peer without
         * S10 support would show anyway.
         */
        case OGS_GTP2_IDENTIFICATION_REQUEST_TYPE:
        case OGS_GTP2_IDENTIFICATION_RESPONSE_TYPE:
        case OGS_GTP2_CONTEXT_REQUEST_TYPE:
        case OGS_GTP2_CONTEXT_RESPONSE_TYPE:
        case OGS_GTP2_CONTEXT_ACKNOWLEDGE_TYPE:
            ogs_warn("S10 message not implemented yet (type:%d)",
                    s10_message.h.type);
            break;
        default:
            ogs_warn("Not implemented(type:%d)", s10_message.h.type);
            break;
        }
        ogs_pkbuf_free(pkbuf);
    }
}

static void s10_handle_timer(mme_event_t *e)
{
    mme_ue_t *mme_ue = mme_ue_find_by_id(e->mme_ue_id);
    if (!mme_ue) {
        ogs_error("S10 guard timer: UE context already removed");
        return;
    }
    if (e->timer_id == MME_S10_TIMER_FWD)
        mme_s10_target_forwarding_done(mme_ue);
    else
        mme_s10_handle_guard_expiry(mme_ue);
}

/* Hook: mme_state_operational(), MME_EVENT_S10_MESSAGE / MME_EVENT_S10_TIMER */
void mme_s10_handle_event(mme_event_t *e)
{
    ogs_assert(e);

    switch (e->id) {
    case MME_EVENT_S10_MESSAGE:
        s10_handle_message(e);
        break;
    case MME_EVENT_S10_TIMER:
        s10_handle_timer(e);
        break;
    default:
        ogs_error("Unknown S10 event[%d]", e->id);
        break;
    }
}
