"""
Firmware version numbers, read from the version strings the devices report.
"""

import re

# A firmware version as major, minor, patch
Version = tuple[int, int, int]
VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def parse_version(text: str) -> Version | None:
    """Returns the first major.minor.patch in a firmware version string, None when it has none."""
    match = VERSION.search(text)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))
