#pragma once
#include <string.h>
#define NULL ((void*)0)
void *malloc(size_t n);
void *calloc(size_t n, size_t m);
void free(void *p);
void abort(void) __attribute__((noreturn));
