#pragma once

#ifndef TREX_SIM
#include <rte_config.h>
#endif

typedef unsigned long ulong;

// Darwin's off_t is already 64 bits.
#define fopen64 fopen
#define ftello64 ftello
#define fseeko64 fseeko
