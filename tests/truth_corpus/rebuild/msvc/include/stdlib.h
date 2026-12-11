#pragma once
#include <stddef.h>
#include <string.h>
void *malloc(size_t n);
void *calloc(size_t n, size_t m);
void free(void *p);
__declspec(noreturn) void abort(void);
__declspec(noreturn) void exit(int);
unsigned long _byteswap_ulong(unsigned long);
unsigned long long _byteswap_uint64(unsigned long long);
unsigned short _byteswap_ushort(unsigned short);
