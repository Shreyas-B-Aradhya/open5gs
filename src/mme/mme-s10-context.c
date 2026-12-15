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
 * S10 inter-MME handover: configuration (mme.s10, mme.s10_reanchor_apn),
 * peer MME list, S10 timers and the per-UE context life cycle.
 */

#include "mme-context.h"
#include "mme-event.h"
#include "mme-s10-handler.h"
#include "mme-s10-path.h"
#include "mme-s10-hook.h"

static OGS_POOL(mme_s10_peer_pool, mme_s10_peer_t);

/* Hook: mme_context_init() */
void mme_s10_context_init(void)
{
    ogs_list_init(&mme_self()->s10.list);
    ogs_pool_init(&mme_s10_peer_pool, ogs_app()->pool.nf);
}

/* Hook: mme_context_final() */
void mme_s10_context_final(void)
{
    mme_s10_peer_remove_all();
    ogs_pool_final(&mme_s10_peer_pool);
}

/*
 * S10 peer MME list. S10 stays disabled unless at least one valid peer is
 * configured. One entry per peer MME, mapping its GUMMEI to an address:
 *
 *   mme:
 *     s10:
 *       - address: 127.0.0.12
 *         plmn_id:
 *           mcc: 999
 *           mnc: 70
 *         mme_gid: 2
 *         mme_code: 1
 *
 * `port` (default: GTPv2-C port) and `family` are optional.
 */
static void mme_s10_parse_peers(ogs_yaml_iter_t *s10_array)
{
    int rv;

    do {
        ogs_yaml_iter_t s10_iter;
        ogs_sockaddr_t *addr = NULL;
        int family = AF_UNSPEC;
        int i, num = 0;
        const char *hostname[OGS_MAX_NUM_OF_HOSTNAME];
        uint16_t port = ogs_gtp_self()->gtpc_port;

        const char *mcc = NULL, *mnc = NULL;
        int mme_gid = -1, mme_code = -1;
        ogs_plmn_id_t plmn_id;

        if (ogs_yaml_iter_type(s10_array) == YAML_MAPPING_NODE) {
            memcpy(&s10_iter, s10_array, sizeof(ogs_yaml_iter_t));
        } else if (ogs_yaml_iter_type(s10_array) == YAML_SEQUENCE_NODE) {
            if (!ogs_yaml_iter_next(s10_array))
                break;
            ogs_yaml_iter_recurse(s10_array, &s10_iter);
        } else if (ogs_yaml_iter_type(s10_array) == YAML_SCALAR_NODE) {
            break;
        } else
            ogs_assert_if_reached();

        while (ogs_yaml_iter_next(&s10_iter)) {
            const char *s10_key = ogs_yaml_iter_key(&s10_iter);
            ogs_assert(s10_key);

            if (!strcmp(s10_key, "family")) {
                const char *v = ogs_yaml_iter_value(&s10_iter);
                if (v) family = atoi(v);
                if (family != AF_UNSPEC &&
                    family != AF_INET && family != AF_INET6) {
                    ogs_warn("Ignore family(%d): AF_UNSPEC(%d), "
                            "AF_INET(%d), AF_INET6(%d) ",
                            family, AF_UNSPEC, AF_INET, AF_INET6);
                    family = AF_UNSPEC;
                }
            } else if (!strcmp(s10_key, "address")) {
                ogs_yaml_iter_t hostname_iter;
                ogs_yaml_iter_recurse(&s10_iter, &hostname_iter);
                ogs_assert(ogs_yaml_iter_type(&hostname_iter) !=
                        YAML_MAPPING_NODE);

                do {
                    if (ogs_yaml_iter_type(&hostname_iter) ==
                            YAML_SEQUENCE_NODE) {
                        if (!ogs_yaml_iter_next(&hostname_iter))
                            break;
                    }

                    ogs_assert(num < OGS_MAX_NUM_OF_HOSTNAME);
                    hostname[num++] = ogs_yaml_iter_value(&hostname_iter);
                } while (ogs_yaml_iter_type(&hostname_iter) ==
                        YAML_SEQUENCE_NODE);
            } else if (!strcmp(s10_key, "port")) {
                const char *v = ogs_yaml_iter_value(&s10_iter);
                if (v) port = atoi(v);
            } else if (!strcmp(s10_key, "plmn_id")) {
                ogs_yaml_iter_t plmn_id_iter;
                ogs_yaml_iter_recurse(&s10_iter, &plmn_id_iter);
                ogs_assert(ogs_yaml_iter_type(&plmn_id_iter) ==
                        YAML_MAPPING_NODE);

                while (ogs_yaml_iter_next(&plmn_id_iter)) {
                    const char *plmn_id_key = ogs_yaml_iter_key(&plmn_id_iter);
                    ogs_assert(plmn_id_key);
                    if (!strcmp(plmn_id_key, "mcc"))
                        mcc = ogs_yaml_iter_value(&plmn_id_iter);
                    else if (!strcmp(plmn_id_key, "mnc"))
                        mnc = ogs_yaml_iter_value(&plmn_id_iter);
                }
            } else if (!strcmp(s10_key, "mme_gid")) {
                const char *v = ogs_yaml_iter_value(&s10_iter);
                if (v) mme_gid = atoi(v);
            } else if (!strcmp(s10_key, "mme_code")) {
                const char *v = ogs_yaml_iter_value(&s10_iter);
                if (v) mme_code = atoi(v);
            } else
                ogs_warn("unknown key `%s`", s10_key);
        }

        if (!num || !mcc || !mnc ||
            mme_gid < 0 || mme_gid > 0xffff ||
            mme_code < 0 || mme_code > 0xff) {
            ogs_error("Ignoring invalid mme.s10 entry: address, "
                    "plmn_id{mcc,mnc}, mme_gid[0-65535] and "
                    "mme_code[0-255] are all required");
            continue;
        }

        ogs_plmn_id_build(&plmn_id, atoi(mcc), atoi(mnc), strlen(mnc));

        if (mme_s10_peer_find_by_gummei(&plmn_id, mme_gid, mme_code)) {
            ogs_error("Ignoring duplicate mme.s10 entry for "
                    "GUMMEI[PLMN:%06x,GID:%d,CODE:%d]",
                    ogs_plmn_id_hexdump(&plmn_id), mme_gid, mme_code);
            continue;
        }

        addr = NULL;
        for (i = 0; i < num; i++) {
            rv = ogs_addaddrinfo(&addr, family, hostname[i], port, 0);
            ogs_assert(rv == OGS_OK);
        }

        ogs_filter_ip_version(&addr,
                ogs_global_conf()->parameter.no_ipv4,
                ogs_global_conf()->parameter.no_ipv6,
                ogs_global_conf()->parameter.prefer_ipv4);

        if (addr == NULL) {
            ogs_error("Ignoring mme.s10 entry: no usable address");
            continue;
        }

        mme_s10_peer_add(addr, &plmn_id, mme_gid, mme_code);

    } while (ogs_yaml_iter_type(s10_array) == YAML_SEQUENCE_NODE);
}


/*
 * Hook: mme_context_parse_config(), keys of the "mme:" section.
 * Returns true if the key is an S10 one.
 */
bool mme_s10_parse_config(const char *mme_key, ogs_yaml_iter_t *mme_iter)
{
    ogs_assert(mme_key);
    ogs_assert(mme_iter);

    if (!strcmp(mme_key, "s10")) {
        ogs_yaml_iter_t s10_array;
        ogs_yaml_iter_recurse(mme_iter, &s10_array);
        mme_s10_parse_peers(&s10_array);
        return true;
    } else if (!strcmp(mme_key, "s10_reanchor_apn")) {
        const char *v = ogs_yaml_iter_value(mme_iter);
        if (v) {
            ogs_cpystrn(mme_self()->s10.reanchor_apn, v,
                    sizeof(mme_self()->s10.reanchor_apn));
            ogs_info("S10: re-anchor APN(s) after relocation [%s]",
                    mme_self()->s10.reanchor_apn);
        }
        return true;
    }

    return false;
}

mme_s10_peer_t *mme_s10_peer_add(ogs_sockaddr_t *addr,
        const ogs_plmn_id_t *plmn_id, uint16_t mme_gid, uint8_t mme_code)
{
    char buf[OGS_ADDRSTRLEN];
    mme_s10_peer_t *peer = NULL;

    ogs_assert(addr);
    ogs_assert(plmn_id);

    ogs_pool_alloc(&mme_s10_peer_pool, &peer);
    ogs_assert(peer);
    memset(peer, 0, sizeof *peer);

    peer->gnode.sa_list = addr;

    ogs_list_init(&peer->gnode.local_list);
    ogs_list_init(&peer->gnode.remote_list);

    memcpy(&peer->plmn_id, plmn_id, sizeof(peer->plmn_id));
    peer->mme_gid = mme_gid;
    peer->mme_code = mme_code;

    ogs_list_add(&mme_self()->s10.list, peer);

    ogs_info("S10 peer MME added: GUMMEI[PLMN:%06x,GID:%d,CODE:%d] "
            "address[%s]", ogs_plmn_id_hexdump(plmn_id), mme_gid, mme_code,
            OGS_ADDR(addr, buf));

    return peer;
}

void mme_s10_peer_remove(mme_s10_peer_t *peer)
{
    ogs_assert(peer);

    ogs_list_remove(&mme_self()->s10.list, peer);

    ogs_gtp_xact_delete_all(&peer->gnode);
    ogs_freeaddrinfo(peer->gnode.sa_list);

    ogs_pool_free(&mme_s10_peer_pool, peer);
}

void mme_s10_peer_remove_all(void)
{
    mme_s10_peer_t *peer = NULL, *next_peer = NULL;

    ogs_list_for_each_safe(&mme_self()->s10.list, next_peer, peer)
        mme_s10_peer_remove(peer);
}

mme_s10_peer_t *mme_s10_peer_find_by_addr(const ogs_sockaddr_t *addr)
{
    mme_s10_peer_t *peer = NULL;

    ogs_assert(addr);

    ogs_list_for_each(&mme_self()->s10.list, peer) {
        if (ogs_sockaddr_is_equal(&peer->gnode.addr, addr) == true)
            break;
    }

    return peer;
}

mme_s10_peer_t *mme_s10_peer_find_by_gummei(
        const ogs_plmn_id_t *plmn_id, uint16_t mme_gid, uint8_t mme_code)
{
    mme_s10_peer_t *peer = NULL;

    ogs_assert(plmn_id);

    ogs_list_for_each(&mme_self()->s10.list, peer) {
        if (memcmp(&peer->plmn_id, plmn_id, sizeof(peer->plmn_id)) == 0 &&
            peer->mme_gid == mme_gid && peer->mme_code == mme_code)
            break;
    }

    return peer;
}

bool mme_s10_is_enabled(void)
{
    return !ogs_list_empty(&mme_self()->s10.list);
}

/* True if the GUMMEI is one this MME serves itself (mme.gummei) */
bool mme_gummei_is_served(
        const ogs_plmn_id_t *plmn_id, uint16_t mme_gid, uint8_t mme_code)
{
    int i, j, k, l;

    ogs_assert(plmn_id);

    for (i = 0; i < mme_self()->num_of_served_gummei; i++) {
        served_gummei_t *g = &mme_self()->served_gummei[i];

        for (j = 0; j < g->num_of_plmn_id; j++) {
            if (memcmp(&g->plmn_id[j], plmn_id, sizeof(*plmn_id)) != 0)
                continue;
            for (k = 0; k < g->num_of_mme_gid; k++) {
                if (g->mme_gid[k] != mme_gid)
                    continue;
                for (l = 0; l < g->num_of_mme_code; l++)
                    if (g->mme_code[l] == mme_code)
                        return true;
            }
        }
    }

    return false;
}


/* S10 timers: handled in mme_s10_handle_timer_event() (MME_EVENT_S10_TIMER) */
static void s10_timer_event_send(int timer_id, void *data)
{
    int rv;
    mme_event_t *e = NULL;

    ogs_assert(data);

    e = mme_event_new(MME_EVENT_S10_TIMER);
    e->timer_id = timer_id;
    e->mme_ue_id = OGS_POINTER_TO_UINT(data);

    rv = ogs_queue_push(ogs_app()->queue, e);
    if (rv != OGS_OK) {
        ogs_error("ogs_queue_push() failed:%d", (int)rv);
        mme_event_free(e);
    }
}

static void mme_timer_s10_guard_expire(void *data)
{
    s10_timer_event_send(MME_S10_TIMER_GUARD, data);
}

static void mme_timer_s10_fwd_expire(void *data)
{
    s10_timer_event_send(MME_S10_TIMER_FWD, data);
}

static ogs_timer_t **s10_timer(mme_ue_t *mme_ue, int timer_id)
{
    ogs_assert(mme_ue);
    ogs_assert(timer_id == MME_S10_TIMER_GUARD ||
            timer_id == MME_S10_TIMER_FWD);
    return timer_id == MME_S10_TIMER_GUARD ?
        &mme_ue->s10.guard : &mme_ue->s10.fwd;
}

/* Start an S10 timer, creating it on first use */
void mme_s10_timer_start(mme_ue_t *mme_ue, int timer_id, ogs_time_t duration)
{
    ogs_timer_t **timer = s10_timer(mme_ue, timer_id);

    if (!*timer) {
        *timer = ogs_timer_add(ogs_app()->timer_mgr,
                timer_id == MME_S10_TIMER_GUARD ?
                    mme_timer_s10_guard_expire : mme_timer_s10_fwd_expire,
                OGS_UINT_TO_POINTER(mme_ue->id));
        if (!*timer) {
            ogs_error("[%s] ogs_timer_add() failed", mme_ue->imsi_bcd);
            return;
        }
    }
    ogs_timer_start(*timer, duration);
}

void mme_s10_timer_stop(mme_ue_t *mme_ue, int timer_id)
{
    ogs_timer_t **timer = s10_timer(mme_ue, timer_id);

    if (*timer)
        ogs_timer_stop(*timer);
}

bool mme_s10_timer_is_running(mme_ue_t *mme_ue, int timer_id)
{
    ogs_timer_t **timer = s10_timer(mme_ue, timer_id);

    return *timer && (*timer)->running;
}

/* Hook: mme_ue_remove() */
void mme_s10_ue_remove(mme_ue_t *mme_ue)
{
    ogs_assert(mme_ue);

    OGS_ASN_CLEAR_DATA(&mme_ue->s10.container);
    if (mme_ue->s10.guard) {
        ogs_timer_delete(mme_ue->s10.guard);
        mme_ue->s10.guard = NULL;
    }
    if (mme_ue->s10.fwd) {
        ogs_timer_delete(mme_ue->s10.fwd);
        mme_ue->s10.fwd = NULL;
    }
}

/*
 * Hook: enb_ue_associate_mme_ue(), before the association.
 * A new S1 context for a UE in the middle of an S10 relocation ends it.
 */
void mme_s10_on_new_s1_context(enb_ue_t *enb_ue, mme_ue_t *mme_ue)
{
    /*
     * The UE has a new S1 context here while an S10 relocation away from
     * this MME was prepared but not completed (e.g. it returned to the
     * source cell): the relocation is over, the sessions are this MME's.
     */
    if (mme_ue && enb_ue && mme_ue->enb_ue_id != enb_ue->id &&
        (mme_ue->s10.state == MME_S10_SRC_REQUESTED ||
         mme_ue->s10.state == MME_S10_SRC_FORWARDING ||
         mme_ue->s10.state == MME_S10_SRC_PREPARED)) {
        ogs_warn("[%s] S10 relocation abandoned: UE back on this MME",
                mme_ue->imsi_bcd);
        /*
         * The target MME is told at once (Relocation Cancel) instead of
         * waiting for its guard timer, and the forwarding tunnels on the
         * source SGW go; the sessions stay with the UE on this MME.
         */
        mme_s10_source_abort(mme_ue, "UE back on this MME");
    }
    /*
     * Source side of a completed relocation still being released (the
     * source eNB has not confirmed the UE Context Release, or the source
     * sessions are being deleted) and the UE starts a new S1 connection
     * on this MME: the UE is back here, the release must not go on and
     * the context must not stay "in relocation" (it would refuse every
     * later Handover Required with state[12]).
     */
    if (mme_ue && mme_ue->s10.state == MME_S10_SRC_COMPLETING &&
        mme_ue->enb_ue_id != enb_ue->id) {
        ogs_warn("[%s] S10 source release interrupted: UE starts a new S1 "
                "connection on this MME", mme_ue->imsi_bcd);
        mme_s10_timer_stop(mme_ue, MME_S10_TIMER_GUARD);
        mme_ue->s10.state = MME_S10_NONE;
        mme_ue_clear_indirect_tunnel(mme_ue);
    }
    /*
     * The UE comes in with a new S1 connection (attach, TAU, Service
     * Request) while a relocation to this MME was still unfinished: the
     * relocation is over. Without this the context would stay "in
     * relocation" and refuse every later handover.
     */
    if (mme_ue && mme_ue->s10.state >= MME_S10_TGT_CREATING &&
        mme_ue->s10.state <= MME_S10_TGT_CLEANUP &&
        mme_ue->enb_ue_id != enb_ue->id) {
        ogs_warn("[%s] S10 relocation to this MME abandoned: UE starts a "
                "new S1 connection", mme_ue->imsi_bcd);
        {
            /*
             * A release of the abandoned target S1 context may still be
             * pending with "remove the UE context" on completion: from now
             * on only that S1 context goes, the UE context stays in use.
             */
            enb_ue_t *old_enb_ue = enb_ue_find_by_id(mme_ue->enb_ue_id);
            if (old_enb_ue && old_enb_ue != enb_ue &&
                old_enb_ue->ue_ctx_rel_action ==
                    S1AP_UE_CTX_REL_UE_CONTEXT_REMOVE)
                old_enb_ue->ue_ctx_rel_action =
                    S1AP_UE_CTX_REL_S1_CONTEXT_REMOVE;
        }
        mme_s10_timer_stop(mme_ue, MME_S10_TIMER_GUARD);
        mme_ue->s10.xact_id = OGS_INVALID_POOL_ID;
        mme_ue->s10.state = MME_S10_NONE;
        mme_ue_clear_indirect_tunnel(mme_ue);
    }

}
