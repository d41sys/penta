"""Start Inspect with its model requests going through the Penta proxy.

Inspect gives its OpenAI client a transport of its own, and httpx then ignores HTTP_PROXY.
"""

import os
import sys

import httpx
from inspect_ai._cli.main import main

_init = httpx.AsyncHTTPTransport.__init__


def _proxied(self, *args, **kwargs):
    if kwargs.get("proxy") is None:
        kwargs["proxy"] = os.environ["HTTP_PROXY"]
    _init(self, *args, **kwargs)


httpx.AsyncHTTPTransport.__init__ = _proxied
sys.exit(main())
