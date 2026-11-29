# test_sfcli.py
import os
import subprocess
import sys
import tempfile
import unittest


class TestSfcli(unittest.TestCase):
    """
    Test TestSfcli
    """

    def execute(self, command, stdin=None):
        proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        out, err = proc.communicate(stdin, timeout=60)
        return out, err, proc.returncode

    def test_help_arg_should_print_help_and_exit(self):
        out, err, code = self.execute([sys.executable, "sfcli.py", "-h"])
        self.assertIn(b"show this help message and exit", out)
        self.assertEqual(b"", err)
        self.assertEqual(0, code)

    def test_e_arg_should_run_the_commands_from_a_file(self):
        # -e FILE used to crash: 'str' object has no attribute 'readline'
        with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as f:
            f.write("help stop\nset cli.debug = 1\n")
        self.addCleanup(os.unlink, f.name)
        out, err, code = self.execute([sys.executable, "sfcli.py", "-n", "-k", "-e", f.name])
        self.assertEqual(b"", err)
        self.assertEqual(0, code)
        self.assertIn(b"Abort the running scan with scan ID", out)
        self.assertIn(b"cli.debug set to True", out)

    def test_e_arg_with_a_missing_file_should_say_so(self):
        out, err, code = self.execute([sys.executable, "sfcli.py", "-n", "-e", "/nonexistent/sfcli-commands.txt"])
        self.assertIn(b"Unable to open /nonexistent/sfcli-commands.txt", out)
        self.assertNotEqual(0, code)

    def test_commands_on_stdin_should_run(self):
        out, err, code = self.execute([sys.executable, "sfcli.py", "-n", "-k"], stdin=b"help delete\n")
        self.assertEqual(0, code)
        self.assertIn(b"Delete a scan with scan ID", out)
