/***************************************************************************************
 * File         : prefetcher/pref_ipcp.c
 * Description  : CSE220 Lab4 - IPCP-style instruction-pointer classifier prefetcher
 *                (after Pakalapati & Panda, "Bouquet of Instruction Pointers", ISCA'20).
 *
 *  Per load PC (IP table, direct-mapped, tagged):
 *    GS   : the PC's current region is dense (>= dense_thresh of its lines touched)
 *           -> stream gs_degree lines ahead in the region's dominant direction.
 *    CS   : constant line stride with 2-bit confidence >= 2
 *           -> keep a prefetch head cs_degree strides ahead of the demand stream.
 *    CPLX : delta-signature table (CSPT) predicts the next deltas
 *           -> chain cplx_degree predictions.
 *    NL   : unclassified PC on a miss -> next line.
 *  All prefetches go through the regular request queues (pref_addto_dest_req_queue),
 *  i.e. through new_mem_req; nothing is placed in a cache directly.
 *
 *  Hardware budget (defaults, per instance):
 *    IP table  256 x (1 v + 9 tag + 52 last_line + 7 stride + 2 conf + 10 sig
 *                     + 1 stream + 1 dir + 52 pref_head + 7 head_stride) = 256 x 142 b = 4.4 KB
 *    CSPT     1024 x (7 stride + 2 conf)                               = 1.1 KB
 *    RST        16 x (1 v + 47 tag + 32 bitmap + 4 dir + 52 last + 1 dense + 4 lru) = 0.3 KB
 *    Filter     64 x 52 b                                               = 0.4 KB
 *    Total ~6.3 KB per instance; DCACHE + MLC instances ~12.6 KB  (limit 256 KB).
 ***************************************************************************************/

#include "prefetcher/pref_ipcp.h"

#include "globals/assert.h"
#include "globals/global_defs.h"
#include "globals/global_types.h"
#include "globals/global_vars.h"
#include "globals/utils.h"

#include "core.param.h"
#include "general.param.h"
#include "memory/memory.param.h"
#include "prefetcher/pref.param.h"
#include "prefetcher/pref_ipcp.param.h"

#include "prefetcher/pref_common.h"

#include "statistics.h"

#define IPCP_TAG_BITS 9
#define IPCP_MAX_DELTA 63 /* 7-bit signed stride field */
#define IPCP_PAGE_LINES 64 /* 4KB / 64B */
#define IPCP_PROC_SHIFT (58 - 6)

static ipcp_prefetchers ipcp;

static Pref_Ipcp* ipcp_alloc(HWP* hwp, HWP_Type dest, Flag is_mlc) {
  Pref_Ipcp* p = (Pref_Ipcp*)calloc(NUM_CORES, sizeof(Pref_Ipcp));
  for (uns i = 0; i < NUM_CORES; i++) {
    p[i].hwp_info = hwp->hwp_info;
    p[i].type = dest;
    p[i].is_mlc = is_mlc;
    p[i].ip_table = (Ipcp_IP_Entry*)calloc(PREF_IPCP_IP_TABLE_N, sizeof(Ipcp_IP_Entry));
    p[i].cspt = (Ipcp_CSPT_Entry*)calloc(PREF_IPCP_CSPT_N, sizeof(Ipcp_CSPT_Entry));
    p[i].rst = (Ipcp_Region*)calloc(PREF_IPCP_RST_N, sizeof(Ipcp_Region));
    p[i].rr_filter = (Addr*)calloc(PREF_IPCP_FILTER_N, sizeof(Addr));
  }
  return p;
}

void pref_ipcp_init(HWP* hwp) {
  if (!pref_hwp_enabled(hwp))
    return;
  hwp->hwp_info->enabled = TRUE;
  ASSERTM(0, PREF_IPCP_REGION_LINES <= 64, "pref_ipcp_region_lines must be <= 64\n");
  if (pref_hwp_instance_enabled(hwp, PREF_TRAIN_LEVEL_DCACHE))
    ipcp.dcache = ipcp_alloc(hwp, pref_hwp_instance_dest(hwp, PREF_TRAIN_LEVEL_DCACHE), FALSE);
  if (pref_hwp_instance_enabled(hwp, PREF_TRAIN_LEVEL_UMLC))
    ipcp.umlc = ipcp_alloc(hwp, pref_hwp_instance_dest(hwp, PREF_TRAIN_LEVEL_UMLC), TRUE);
  if (pref_hwp_instance_enabled(hwp, PREF_TRAIN_LEVEL_UL1))
    ipcp.ul1 = ipcp_alloc(hwp, pref_hwp_instance_dest(hwp, PREF_TRAIN_LEVEL_UL1), TRUE);
}

/* -------------------------------------------------------------------------- */

static inline uns ipcp_popcount(uns64 x) {
  return (uns)__builtin_popcountll(x);
}

static inline uns ipcp_sig_next(uns sig, int delta) {
  return ((sig << 1) ^ ((uns)delta & 0x7f)) & (PREF_IPCP_CSPT_N - 1);
}

/* issue one prefetch for line index `target`, trained on access to line `cur` */
static Flag ipcp_issue(Pref_Ipcp* p, uns8 proc_id, Addr cur, Addr target) {
  if ((target >> IPCP_PROC_SHIFT) != (cur >> IPCP_PROC_SHIFT))
    return TRUE; /* wrapped / crosses the proc-id bits: drop, keep going */
  if ((p->is_mlc || !PREF_IPCP_CROSS_PAGE) && (target / IPCP_PAGE_LINES) != (cur / IPCP_PAGE_LINES))
    return TRUE; /* physical-address level: stay inside the 4KB page */
  uns f = (uns)(target % PREF_IPCP_FILTER_N);
  if (p->rr_filter[f] == target)
    return TRUE; /* recently requested */
  if (!pref_addto_dest_req_queue(proc_id, p->type, target, p->hwp_info->id))
    return FALSE; /* queue full */
  p->rr_filter[f] = target;
  return TRUE;
}

/* region stream table: returns the region entry for line L after updating it */
static Ipcp_Region* ipcp_region_update(Pref_Ipcp* p, Addr L) {
  Addr reg = L / PREF_IPCP_REGION_LINES;
  uns off = (uns)(L % PREF_IPCP_REGION_LINES);
  Ipcp_Region* r = NULL;
  Ipcp_Region* victim = &p->rst[0];
  for (uns i = 0; i < PREF_IPCP_RST_N; i++) {
    if (p->rst[i].valid && p->rst[i].region == reg) {
      r = &p->rst[i];
      break;
    }
    if (!p->rst[i].valid)
      victim = &p->rst[i];
    else if (victim->valid && p->rst[i].lru < victim->lru)
      victim = &p->rst[i];
  }
  if (!r) {
    r = victim;
    memset(r, 0, sizeof(*r));
    r->valid = TRUE;
    r->region = reg;
    r->last_line = L;
  }
  r->lru = ++p->tick;
  if (L > r->last_line)
    r->dir_ctr = MIN2(r->dir_ctr + 1, 7);
  else if (L < r->last_line)
    r->dir_ctr = MAX2(r->dir_ctr - 1, -8);
  r->last_line = L;
  r->bitmap |= (1ULL << off);
  r->dense = ipcp_popcount(r->bitmap) >= PREF_IPCP_DENSE_THRESH;
  return r;
}

static void ipcp_train(Pref_Ipcp* p, uns8 proc_id, Addr lineAddr, Addr loadPC, Flag is_miss) {
  if (!p || loadPC == 0 || loadPC == (Addr)-1)
    return;
  Addr L = lineAddr >> LOG2(DCACHE_LINE_SIZE);
  uns scale = p->is_mlc ? PREF_IPCP_MLC_SCALE : 1;

  Ipcp_Region* reg = ipcp_region_update(p, L);

  uns idx = (uns)((loadPC ^ (loadPC >> 11) ^ (loadPC >> 23)) % PREF_IPCP_IP_TABLE_N);
  uns tag = (uns)((loadPC / PREF_IPCP_IP_TABLE_N) & N_BIT_MASK(IPCP_TAG_BITS));
  Ipcp_IP_Entry* e = &p->ip_table[idx];

  if (!e->valid || e->tag != tag) {
    memset(e, 0, sizeof(*e));
    e->valid = TRUE;
    e->tag = tag;
    e->last_line = L;
    e->pref_head = L;
    if (is_miss && PREF_IPCP_NL_ON)
      ipcp_issue(p, proc_id, L, L + 1);
    return;
  }

  int64 d64 = (int64)L - (int64)e->last_line;
  if (d64 == 0)
    return; /* same line: nothing to learn */

  if (d64 > IPCP_MAX_DELTA || d64 < -IPCP_MAX_DELTA) {
    /* delta does not fit the stride field: lose confidence, restart history */
    if (e->conf)
      e->conf--;
    else
      e->stride = 0;
    e->sig = 0;
    e->last_line = L;
    e->stream_valid = reg->dense;
    e->stream_dir = reg->dir_ctr >= 0 ? 1 : -1;
    if (is_miss && PREF_IPCP_NL_ON && !e->stream_valid)
      ipcp_issue(p, proc_id, L, L + 1);
    return;
  }
  int delta = (int)d64;

  /* --- CS training --- */
  if (delta == e->stride) {
    e->conf = MIN2(e->conf + 1, 3);
  } else if (e->conf > 0) {
    e->conf--;
  } else {
    e->stride = delta;
  }

  /* --- CPLX training --- */
  Ipcp_CSPT_Entry* c = &p->cspt[e->sig];
  if (c->stride == delta) {
    c->conf = MIN2(c->conf + 1, 3);
  } else if (c->conf > 0) {
    c->conf--;
  } else {
    c->stride = delta;
  }
  e->sig = ipcp_sig_next(e->sig, delta);

  /* --- GS --- */
  e->stream_valid = reg->dense;
  e->stream_dir = reg->dir_ctr >= 0 ? 1 : -1;
  e->last_line = L;

  /* --- issue, in IPCP priority order: GS > CS > CPLX > NL --- */
  if (e->stream_valid) {
    uns deg = PREF_IPCP_GS_DEGREE * scale;
    for (uns k = 1; k <= deg; k++)
      if (!ipcp_issue(p, proc_id, L, L + (int64)e->stream_dir * k))
        break;
    return;
  }

  if (e->conf >= 2 && e->stride != 0) {
    int s = e->stride;
    uns ahead = PREF_IPCP_CS_DEGREE * scale;
    /* restart the head if the stride changed or the demand stream passed it */
    if (e->pref_head_stride != s || (s > 0 && e->pref_head <= L) || (s < 0 && e->pref_head >= L) ||
        ((int64)e->pref_head - (int64)L) / s > (int64)ahead) {
      e->pref_head = L;
      e->pref_head_stride = s;
    }
    uns issued = 0;
    while (issued < PREF_IPCP_CS_ISSUE * scale && ((int64)e->pref_head - (int64)L) / s < (int64)ahead) {
      Addr t = (Addr)((int64)e->pref_head + s);
      if (!ipcp_issue(p, proc_id, L, t))
        break;
      e->pref_head = t;
      issued++;
    }
    return;
  }

  Ipcp_CSPT_Entry* pc = &p->cspt[e->sig];
  if (pc->conf >= 1 && pc->stride != 0) {
    uns s = e->sig;
    Addr a = L;
    uns deg = PREF_IPCP_CPLX_DEGREE * scale;
    for (uns k = 0; k < deg; k++) {
      Ipcp_CSPT_Entry* q = &p->cspt[s];
      if (q->conf == 0 || q->stride == 0)
        break;
      a = (Addr)((int64)a + q->stride);
      if (!ipcp_issue(p, proc_id, L, a))
        break;
      s = ipcp_sig_next(s, q->stride);
    }
    return;
  }

  if (is_miss && PREF_IPCP_NL_ON)
    ipcp_issue(p, proc_id, L, L + 1);
}

/* -------------------------------------------------------------------------- */
/* HWP hooks. The dl0 dispatcher carries no proc_id (single core).            */

void pref_ipcp_dl0_miss(Addr lineAddr, Addr loadPC) {
  if (ipcp.dcache)
    ipcp_train(&ipcp.dcache[0], 0, lineAddr, loadPC, TRUE);
}
void pref_ipcp_dl0_hit(Addr lineAddr, Addr loadPC) {
  if (ipcp.dcache)
    ipcp_train(&ipcp.dcache[0], 0, lineAddr, loadPC, FALSE);
}
/* first demand hit on a prefetched dcache line: exclusive with dl0_hit, so train */
void pref_ipcp_dl0_pref_hit(Addr lineAddr, Addr loadPC) {
  if (ipcp.dcache)
    ipcp_train(&ipcp.dcache[0], 0, lineAddr, loadPC, FALSE);
}

void pref_ipcp_umlc_miss(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist) {
  if (ipcp.umlc)
    ipcp_train(&ipcp.umlc[proc_id], proc_id, lineAddr, loadPC, TRUE);
}
void pref_ipcp_umlc_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist) {
  if (ipcp.umlc)
    ipcp_train(&ipcp.umlc[proc_id], proc_id, lineAddr, loadPC, FALSE);
}
/* umlc_hit already fires for every demand MLC hit (prefetched or not) */
void pref_ipcp_umlc_pref_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist) {}

void pref_ipcp_ul1_miss(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist) {
  if (ipcp.ul1)
    ipcp_train(&ipcp.ul1[proc_id], proc_id, lineAddr, loadPC, TRUE);
}
void pref_ipcp_ul1_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist) {
  if (ipcp.ul1)
    ipcp_train(&ipcp.ul1[proc_id], proc_id, lineAddr, loadPC, FALSE);
}
void pref_ipcp_ul1_pref_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist) {}
