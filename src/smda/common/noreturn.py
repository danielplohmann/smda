"""Imported functions that never return to their caller, shared by every native backend."""

import re

#: imported functions that never return to their caller. A call to one ends the block, and the
#: compiler places whatever comes next (a literal pool, the next function) straight behind it:
#: GCC's ``-fstack-protector`` epilogue is ``blx __stack_chk_fail`` followed by the pool.
NORETURN_APIS = frozenset(
    {
        "__stack_chk_fail",
        "__stack_chk_fail_local",
        "__fortify_fail",
        "__chk_fail",
        "__assert_fail",
        "__assert_perror_fail",
        "__assert2",
        # the CRT's assert handlers, which mingw-w64 declares noreturn; MSVC's may return
        # from the debug dialog, but its assert branches over the call to the code after
        "_assert",
        "_wassert",
        "abort",
        "exit",
        "_exit",
        "_Exit",
        "quick_exit",
        "pthread_exit",
        "err",
        "errx",
        "verr",
        "verrx",
        "longjmp",
        "_longjmp",
        "siglongjmp",
        "__longjmp_chk",
        "__cxa_throw",
        "__cxa_rethrow",
        "__cxa_bad_cast",
        "__cxa_bad_typeid",
        "__cxa_pure_virtual",
        "__cxa_call_unexpected",
        "_Unwind_Resume",
        "_ZSt9terminatev",
        "ExitProcess",
        "ExitThread",
        "FreeLibraryAndExitThread",
        "RaiseFailFastException",
        "_CxxThrowException",
        "_invalid_parameter_noinfo_noreturn",
        "_amsg_exit",
        "__cxa_throw_bad_array_new_length",
        "__std_terminate",
        "terminate",
        "__libc_fatal",
        # macOS assert()
        "__assert_rtn",
    }
)


#: libstdc++'s ``std::__throw_*`` helpers (``_ZSt20__throw_length_errorPKc``, ...)
_STD_THROW_RE = re.compile(r"^_ZSt\d+__throw_\w+$")


def is_noreturn_api(api):
    """Whether an import name resolved for a call target never returns (``@`` versions dropped)."""
    if not isinstance(api, str) or not api:
        return False
    name = api.split("@", 1)[0]
    if name in NORETURN_APIS or _STD_THROW_RE.match(name):
        return True
    # Mach-O symbols carry one extra leading underscore (`__Unwind_Resume`, `___stack_chk_fail`)
    return name.startswith("_") and (name[1:] in NORETURN_APIS or bool(_STD_THROW_RE.match(name[1:])))
