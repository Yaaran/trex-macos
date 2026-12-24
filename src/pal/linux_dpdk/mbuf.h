#ifndef MBUF_H
#define MBUF_H
/*
 Hanoh Haim
 Cisco Systems, Inc.
*/

/*
Copyright (c) 2015-2016 Cisco Systems, Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/


#include <rte_config.h>
#include <stdint.h>
#include <rte_mbuf.h>
#include <rte_random.h>
#include <rte_ip.h>

typedef struct rte_mbuf  rte_mbuf_t;
inline void utl_rte_pktmbuf_check(struct rte_mbuf *m) {}
typedef struct rte_mempool rte_mempool_t;

#ifdef __APPLE__
#include <rte_mbuf_dyn.h>

// The external PMDs always use DPDK reference counts. TRex's optional
// per-core fast path must not change the mbuf layout or free semantics.
static inline void rte_mbuf_set_as_core_local(rte_mbuf *) {}
static inline void rte_mbuf_set_as_core_multi(rte_mbuf *) {}
static inline void rte_mbuf_set_as_core_const(rte_mbuf *) {}

extern int trex_tunnel_offset;
void trex_register_mbuf_fields();
#endif

#include "common_mbuf.h"

inline void utl_rte_mempool_delete(rte_mempool_t * & pool){
}


static inline unsigned rte_mempool_count(rte_mempool_t  *mp){
        return rte_mempool_avail_count(mp);
}


static inline void hw_checksum_sim(struct rte_mbuf *m){
    /* not required */
}


#endif
