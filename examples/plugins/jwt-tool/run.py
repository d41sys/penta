"""Start jwt_tool with its config file in place.

On its first start jwt_tool only writes that file and stops, and every Penta run has a fresh
home folder. Python 3.14 and newer also refuse the comments jwt_tool writes into it as keys.
"""

import configparser
import contextlib
import io
import pathlib
import runpy
import sys

configparser.RawConfigParser._validate_key_contents = lambda self, key: None

sys.argv = sys.argv[1:]
if not (pathlib.Path.home() / ".jwt_tool" / "jwtconf.ini").is_file():
    with contextlib.redirect_stdout(io.StringIO()), contextlib.suppress(SystemExit):
        runpy.run_path(sys.argv[0], run_name="__main__")
runpy.run_path(sys.argv[0], run_name="__main__")
