/* pc_profile: per-load-PC miss / access-pattern profiler (CSE220 lab4).
 * Analysis-only instrumentation, enabled with --pc_profile 1. It does not
 * affect timing. Counts on-path retired loads after FULL_WARMUP and writes
 * <OUTPUT_DIR>/pc_profile.csv at the final stat dump. */
#ifndef __PC_PROFILE_H__
#define __PC_PROFILE_H__

#include "globals/global_types.h"

#ifdef __cplusplus
extern "C" {
#endif

void pc_profile_retire(Op* op);                                   /* every retired uop (in order) */
void pc_profile_mlc_miss(Addr load_pc, Addr addr, Flag off_path); /* demand load MLC miss */
void pc_profile_reset(void);                                      /* end of warmup */
void pc_profile_dump(void);                                       /* final dump */

#ifdef __cplusplus
}
#endif

#endif
