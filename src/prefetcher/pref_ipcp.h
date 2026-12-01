/***************************************************************************************
 * File         : prefetcher/pref_ipcp.h
 * Description  : CSE220 Lab4 - IPCP-style instruction-pointer classifier prefetcher.
 *                Each load PC is classified as Constant Stride (CS), Complex Stride
 *                (CPLX, delta-signature table) or Global Stream (GS, region density);
 *                otherwise an optional next-line (NL) fallback is used.
 ***************************************************************************************/
#ifndef __PREF_IPCP_H__
#define __PREF_IPCP_H__

#include "pref_common.h"

typedef struct Ipcp_IP_Entry_Struct {
  Flag valid;
  uns tag;            // IPCP_TAG_BITS-bit PC tag
  Addr last_line;     // last line index touched by this PC
  int stride;         // CS stride (lines)
  uns conf;           // 2-bit CS confidence
  uns sig;            // CPLX delta signature
  Flag stream_valid;  // GS: this PC touched a dense region
  int stream_dir;     // +1 / -1
  Addr pref_head;     // furthest line already prefetched along the CS stride
  int pref_head_stride;
} Ipcp_IP_Entry;

typedef struct Ipcp_CSPT_Entry_Struct {
  int stride;
  uns conf;
} Ipcp_CSPT_Entry;

typedef struct Ipcp_Region_Struct {
  Flag valid;
  Addr region;      // region tag (line_index >> log2(lines per region))
  uns64 bitmap;     // lines touched in the region
  int dir_ctr;      // saturating direction counter
  Addr last_line;
  Counter lru;
  Flag dense;
} Ipcp_Region;

typedef struct Pref_Ipcp_Struct {
  HWP_Info* hwp_info;
  HWP_Type type;
  Flag is_mlc;  // trained at the MLC (physical address: stay inside 4KB page)
  Ipcp_IP_Entry* ip_table;
  Ipcp_CSPT_Entry* cspt;
  Ipcp_Region* rst;
  Counter tick;
  // simple recent-prefetch filter to avoid flooding the queue with duplicates
  Addr* rr_filter;
} Pref_Ipcp;

typedef struct {
  Pref_Ipcp* dcache;
  Pref_Ipcp* umlc;
  Pref_Ipcp* ul1;
} ipcp_prefetchers;

/* HWP interface */
void pref_ipcp_init(HWP* hwp);
void pref_ipcp_dl0_miss(Addr lineAddr, Addr loadPC);
void pref_ipcp_dl0_hit(Addr lineAddr, Addr loadPC);
void pref_ipcp_dl0_pref_hit(Addr lineAddr, Addr loadPC);
void pref_ipcp_umlc_miss(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);
void pref_ipcp_umlc_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);
void pref_ipcp_umlc_pref_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);
void pref_ipcp_ul1_miss(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);
void pref_ipcp_ul1_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);
void pref_ipcp_ul1_pref_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);

#endif /* __PREF_IPCP_H__ */
