import os
import subprocess
import sys
import unittest

import smda


def _inFreshInterpreter(code):
    env = dict(os.environ)
    source_root = os.path.dirname(os.path.dirname(os.path.abspath(smda.__file__)))
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [source_root, env.get("PYTHONPATH")]))
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, check=True)
    return result.stdout.strip()


class TestSymbolLibrariesLoadOnDemand(unittest.TestCase):
    def test_plain_import_leaves_the_pdb_reader_and_the_demangler_out(self):
        code = (
            "import sys, smda.Disassembler, smda.common.SmdaReport\n"
            "print(sorted(name for name in sys.modules if name.split('.')[0] in ('purepdb', 'demangle')))\n"
        )
        self.assertEqual(_inFreshInterpreter(code), "[]")

    def test_the_demangler_arrives_with_the_first_mangled_name(self):
        code = (
            "import sys\n"
            "from smda.common.labelprovider.ItaniumDemangler import demangle_itanium_symbol\n"
            "before = 'demangle' in sys.modules\n"
            "print(before, demangle_itanium_symbol('_ZN3foo3barEv'), 'demangle' in sys.modules)\n"
        )
        self.assertEqual(_inFreshInterpreter(code), "False foo::bar() True")


if __name__ == "__main__":
    unittest.main()
