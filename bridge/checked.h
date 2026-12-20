#ifndef TEMP_LAJU_CHECKED_H
#define TEMP_LAJU_CHECKED_H
#include "bridge.h"
#include <stdlib.h>

/* No longjmp through partially filled files. Adapter publishes only after
 * compile_standalone returns with a valid length. This profile fails closed. */
static inline _Noreturn void br_fail(void) { _Exit(70); }

/* Decode low bits to their two's-complement signed *value* without the
 * implementation-defined cast of an out-of-range unsigned value to signed. */
static inline int32_t br_bits_i32(uint64_t v) {
    uint32_t b = (uint32_t)v;
    return b <= INT32_MAX ? (int32_t)b : -1 - (int32_t)(UINT32_MAX - b);
}
static inline int64_t br_bits_i64(uint64_t b) {
    return b <= INT64_MAX ? (int64_t)b : -1 - (int64_t)(UINT64_MAX - b);
}

/* GCC and Clang's overflow builtins compute in mathematical precision before
 * conversion to the destination width. Never rely on signed C wraparound. */
#define CHECKED3(name, T) \
static inline T br_add_##name(T a, T b) { T r; if (__builtin_add_overflow(a,b,&r)) br_fail(); return r; } \
static inline T br_sub_##name(T a, T b) { T r; if (__builtin_sub_overflow(a,b,&r)) br_fail(); return r; } \
static inline T br_mul_##name(T a, T b) { T r; if (__builtin_mul_overflow(a,b,&r)) br_fail(); return r; }
#define UDIVREM(name,T) \
static inline T br_div_##name(T a,T b) { if (b == 0) br_fail(); return (T)(a/b); } \
static inline T br_rem_##name(T a,T b) { if (b == 0) br_fail(); return (T)(a%b); }
#define SDIVREM(name,T,lowest) \
static inline T br_div_##name(T a,T b) { if (b == 0 || (a == lowest && b == -1)) br_fail(); return (T)(a/b); } \
static inline T br_rem_##name(T a,T b) { if (b == 0 || (a == lowest && b == -1)) br_fail(); return (T)(a%b); }
CHECKED3(u8,uint8_t)
CHECKED3(u32,uint32_t)
CHECKED3(usize,size_t)
CHECKED3(i32,int32_t)
CHECKED3(i64,int64_t)
UDIVREM(u8,uint8_t)
UDIVREM(u32,uint32_t)
UDIVREM(usize,size_t)
SDIVREM(i32,int32_t,INT32_MIN)
SDIVREM(i64,int64_t,INT64_MIN)
#undef CHECKED3
#undef UDIVREM
#undef SDIVREM
#endif
