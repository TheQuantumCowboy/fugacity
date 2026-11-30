"""Lets `python -m fugacity ...` run the command line tool."""

import sys

from .cli import main

sys.exit(main())
