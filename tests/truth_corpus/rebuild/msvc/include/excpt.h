#pragma once
#define GetExceptionCode _exception_code
unsigned long __cdecl _exception_code(void);
#define EXCEPTION_EXECUTE_HANDLER 1
#define EXCEPTION_CONTINUE_SEARCH 0
