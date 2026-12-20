/* Isolated experimental ABI. No Laju production or target runtime dependency. */
#ifndef TEMP_LAJU_BRIDGE_H
#define TEMP_LAJU_BRIDGE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <limits.h>
#if !defined(__linux__) || !defined(__x86_64__) || defined(__ILP32__)
#error "this host adapter is specific to Linux x86-64 LP64"
#endif
_Static_assert(CHAR_BIT == 8 && sizeof(size_t) == 8 && sizeof(void *) == 8,
               "requires the pinned Linux x86-64 ABI");
typedef struct { const uint8_t *p; size_t n; } LRead;
typedef struct { uint8_t *p; size_t n; } LWrite;
int32_t F_compile_standalone(LRead source, LWrite scratch, LWrite output);
#endif
