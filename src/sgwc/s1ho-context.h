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
 * SGW-C, S1 handover with SGW relocation (TS 23.401 5.5.1.2.2): the data
 * kept on the UE. context.h holds one member of this type (sgwc_ue_t.s1ho).
 */

#ifndef SGWC_S1HO_CONTEXT_H
#define SGWC_S1HO_CONTEXT_H

#include "ogs-gtp.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ogs_gtp_xact_t.modify_action of the S5 Modify Bearer Requests (step 16a) */
#define OGS_GTP_MODIFY_IN_S1_HANDOVER_SGW_RELOCATION 0x61

typedef struct sgwc_s1ho_ue_s {
    /* S5 Modify Bearer Requests still out for an S1 handover (step 16a) */
    int             s5_outstanding;
    uint8_t         s5_cause;
    ogs_pool_id_t   s11_xact_id;    /* the MME's Modify Bearer Request */
} sgwc_s1ho_ue_t;

#ifdef __cplusplus
}
#endif

#endif /* SGWC_S1HO_CONTEXT_H */
