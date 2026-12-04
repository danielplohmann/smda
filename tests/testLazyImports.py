import os
import subprocess
import sys
import unittest

import smda
from smda.common.SmdaFunction import SmdaFunction
from smda.Disassembler import Disassembler


class TestDotNetLoadsOnDemand(unittest.TestCase):
    def test_plain_import_leaves_the_dotnet_parsers_out(self):
        code = (
            "import sys, smda.Disassembler, smda.common.SmdaReport\n"
            "print(sorted(name for name in sys.modules if name.split('.')[0] in ('dnfile', 'dncil')))\n"
        )
        env = dict(os.environ)
        source_root = os.path.dirname(os.path.dirname(os.path.abspath(smda.__file__)))
        env["PYTHONPATH"] = os.pathsep.join(filter(None, [source_root, env.get("PYTHONPATH")]))
        result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, check=True)
        self.assertEqual(result.stdout.strip(), "[]")

    def test_cil_backend_and_escaper_still_arrive(self):
        self.assertEqual(type(Disassembler(backend="cil").disassembler).__name__, "CilDisassembler")
        self.assertEqual(SmdaFunction.getInstructionEscaper("cil").__name__, "CilInstructionEscaper")


if __name__ == "__main__":
    unittest.main()
