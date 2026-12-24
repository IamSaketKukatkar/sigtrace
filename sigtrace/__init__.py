"""sigtrace: work out how a request signature is built from several captures.

Given several captures of the same API call (HAR files, or mitmproxy-style
JSON), sigtrace works out which parts of each request are static, which change,
and *how* the changing ones are built. It is meant for APIs you own or are
authorised to test. See the README "Ethics and scope" section.
"""

__version__ = "0.1.0"
