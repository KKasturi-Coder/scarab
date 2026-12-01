/* pc_profile.cc: per-load-PC miss / access-pattern profiler (CSE220 lab4).
 *
 * For every static load PC (on-path, retired, after warmup) it records:
 *   - dcache misses (op->oracle_info.dcmiss, i.e. DCACHE_MISS_LD_ONPATH events)
 *   - MLC demand-load misses (counted where MLC_MISS is counted, keyed by req->loadPC)
 *   - number of unique byte addresses and unique cache lines it loaded
 *   - address-delta statistics (zero delta, +-1 line, top-K byte deltas)
 *   - address dependence: the most recent load whose value feeds this load's
 *     address registers (register dataflow tracked at retire), used to detect
 *     indirect A[B[i]] patterns.
 * Pure observation: nothing here feeds back into the timing model. */

#include "pc_profile.h"

extern "C" {
#include "globals/assert.h"
#include "globals/global_defs.h"
#include "globals/global_types.h"
#include "globals/global_vars.h"
#include "globals/utils.h"

#include "general.param.h"
#include "isa/isa_macros.h"
#include "op.h"
}

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

const int K_DELTA = 16;
const int K_PROD = 4;
const int LINE_BITS = 6;

/* space-saving top-K counter (Metwally et al.): any key with true frequency
 * > N/K is guaranteed to be tracked; counts may overestimate by <= min count */
template <int K>
struct TopK {
  int64_t key[K];
  uint64_t cnt[K];
  int n = 0;
  void add(int64_t k) {
    for (int i = 0; i < n; i++)
      if (key[i] == k) {
        cnt[i]++;
        return;
      }
    if (n < K) {
      key[n] = k;
      cnt[n++] = 1;
      return;
    }
    int m = 0;
    for (int i = 1; i < K; i++)
      if (cnt[i] < cnt[m])
        m = i;
    key[m] = k;
    cnt[m]++;
  }
  std::vector<std::pair<uint64_t, int64_t>> sorted() const {
    std::vector<std::pair<uint64_t, int64_t>> v;
    for (int i = 0; i < n; i++)
      v.push_back({cnt[i], key[i]});
    std::sort(v.rbegin(), v.rend());
    return v;
  }
};

struct PCStat {
  uint64_t accesses = 0;
  uint64_t dc_miss = 0;
  uint64_t mlc_miss = 0;      /* on-path demand load MLC misses */
  uint64_t mlc_miss_all = 0;  /* incl. wrong-path */
  uint64_t uniq_addr = 0;
  uint64_t uniq_line = 0;
  Addr last_va = 0;
  bool has_last = false;
  uint64_t d_zero = 0, d_line_p1 = 0, d_line_m1 = 0, d_same_line = 0;
  TopK<K_DELTA> deltas;
  uint64_t dep_any = 0, dep_self = 0;
  TopK<K_PROD> prod;
};

/* open-addressing set of 64-bit hashes (0 reserved as empty) */
struct FlatSet {
  std::vector<uint64_t> t;
  size_t n = 0;
  FlatSet() : t(1 << 20, 0) {}
  void clear() {
    std::vector<uint64_t>(1 << 20, 0).swap(t);
    n = 0;
  }
  bool insert(uint64_t h) {
    if (h == 0)
      h = 1;
    if ((n + 1) * 2 > t.size())
      grow();
    size_t mask = t.size() - 1, i = h & mask;
    while (t[i]) {
      if (t[i] == h)
        return false;
      i = (i + 1) & mask;
    }
    t[i] = h;
    n++;
    return true;
  }
  void grow() {
    std::vector<uint64_t> old;
    old.swap(t);
    t.assign(old.size() * 2, 0);
    n = 0;
    for (uint64_t h : old)
      if (h)
        insert(h);
  }
};

inline uint64_t mix(uint64_t x) {
  x ^= x >> 33;
  x *= 0xff51afd7ed558ccdULL;
  x ^= x >> 33;
  x *= 0xc4ceb9fe1a85ec53ULL;
  x ^= x >> 33;
  return x;
}

std::unordered_map<Addr, PCStat> stats;
FlatSet uniq_addr_set, uniq_line_set;
uint64_t insts = 0, uops = 0, tot_dc_miss = 0, tot_mlc_miss = 0, tot_mlc_miss_all = 0;

/* register taint: most recent load (pc, sequence number) whose value flows into the register */
const int NREG = 1024;
Addr taint_pc[NREG];
uint64_t taint_seq[NREG];
uint64_t load_seq = 0;

}  // namespace

extern "C" void pc_profile_retire(Op* op) {
  if (!PC_PROFILE)
    return;
  const Static_Op_Info* u = op->uop;
  uops++;
  if (op->eom)
    insts++;

  /* most recent load feeding any source register */
  Addr src_pc = 0;
  uint64_t src_seq = 0;
  for (uns i = 0; i < u->num_src_regs; i++) {
    uns id = u->srcs[i].id;
    if (id < NREG && taint_seq[id] > src_seq) {
      src_seq = taint_seq[id];
      src_pc = taint_pc[id];
    }
  }

  if (u->mem_type == MEM_LD) {
    Addr pc = op->inst->addr;
    Addr va = op->oracle_info.va;
    PCStat& s = stats[pc];
    s.accesses++;
    if (op->oracle_info.dcmiss) {
      s.dc_miss++;
      tot_dc_miss++;
    }
    if (uniq_addr_set.insert(mix(pc * 0x9e3779b97f4a7c15ULL ^ va)))
      s.uniq_addr++;
    if (uniq_line_set.insert(mix(pc * 0x9e3779b97f4a7c15ULL ^ (va >> LINE_BITS) ^ 0x5bd1e995ULL)))
      s.uniq_line++;
    if (s.has_last) {
      int64_t d = (int64_t)(va - s.last_va);
      int64_t ld = (int64_t)(va >> LINE_BITS) - (int64_t)(s.last_va >> LINE_BITS);
      if (d == 0)
        s.d_zero++;
      else
        s.deltas.add(d);
      if (ld == 0)
        s.d_same_line++;
      else if (ld == 1)
        s.d_line_p1++;
      else if (ld == -1)
        s.d_line_m1++;
    }
    s.last_va = va;
    s.has_last = true;
    if (src_seq) {
      s.dep_any++;
      if (src_pc == pc)
        s.dep_self++;
      s.prod.add((int64_t)src_pc);
    }
    /* the load's destinations now carry this load's value */
    load_seq++;
    for (uns i = 0; i < u->num_dest_regs; i++) {
      uns id = u->dests[i].id;
      if (id < NREG) {
        taint_pc[id] = pc;
        taint_seq[id] = load_seq;
      }
    }
  } else {
    for (uns i = 0; i < u->num_dest_regs; i++) {
      uns id = u->dests[i].id;
      if (id < NREG) {
        taint_pc[id] = src_pc;
        taint_seq[id] = src_seq;
      }
    }
  }
}

extern "C" void pc_profile_mlc_miss(Addr load_pc, Addr addr, Flag off_path) {
  if (!PC_PROFILE)
    return;
  (void)addr;
  PCStat& s = stats[load_pc];
  s.mlc_miss_all++;
  tot_mlc_miss_all++;
  if (!off_path) {
    s.mlc_miss++;
    tot_mlc_miss++;
  }
}

extern "C" void pc_profile_reset(void) {
  if (!PC_PROFILE)
    return;
  /* keep register taint (architectural state); restart all counters */
  stats.clear();
  uniq_addr_set.clear();
  uniq_line_set.clear();
  insts = uops = tot_dc_miss = tot_mlc_miss = tot_mlc_miss_all = 0;
}

extern "C" void pc_profile_dump(void) {
  if (!PC_PROFILE)
    return;
  std::string path = std::string(OUTPUT_DIR) + "/pc_profile.csv";
  FILE* f = fopen(path.c_str(), "w");
  if (!f) {
    perror("pc_profile fopen");
    return;
  }
  fprintf(f, "# insts=%llu uops=%llu dc_miss=%llu mlc_miss=%llu mlc_miss_all=%llu\n", (unsigned long long)insts,
          (unsigned long long)uops, (unsigned long long)tot_dc_miss, (unsigned long long)tot_mlc_miss,
          (unsigned long long)tot_mlc_miss_all);
  fprintf(f,
          "pc,accesses,dc_miss,mlc_miss,mlc_miss_all,uniq_addr,uniq_line,d_zero,d_same_line,d_line_p1,d_line_m1,"
          "delta1,delta1_cnt,delta2,delta2_cnt,delta3,delta3_cnt,dep_any,dep_self,prod1,prod1_cnt,prod2,prod2_cnt\n");
  for (auto& kv : stats) {
    const PCStat& s = kv.second;
    auto d = s.deltas.sorted();
    auto p = s.prod.sorted();
    while (d.size() < 3)
      d.push_back({0, 0});
    while (p.size() < 2)
      p.push_back({0, 0});
    fprintf(f, "0x%llx,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,", (unsigned long long)kv.first,
            (unsigned long long)s.accesses, (unsigned long long)s.dc_miss, (unsigned long long)s.mlc_miss,
            (unsigned long long)s.mlc_miss_all, (unsigned long long)s.uniq_addr, (unsigned long long)s.uniq_line,
            (unsigned long long)s.d_zero, (unsigned long long)s.d_same_line, (unsigned long long)s.d_line_p1,
            (unsigned long long)s.d_line_m1);
    for (int i = 0; i < 3; i++)
      fprintf(f, "%lld,%llu,", (long long)d[i].second, (unsigned long long)d[i].first);
    fprintf(f, "%llu,%llu,0x%llx,%llu,0x%llx,%llu\n", (unsigned long long)s.dep_any, (unsigned long long)s.dep_self,
            (unsigned long long)p[0].second, (unsigned long long)p[0].first, (unsigned long long)p[1].second,
            (unsigned long long)p[1].first);
  }
  fclose(f);
}
