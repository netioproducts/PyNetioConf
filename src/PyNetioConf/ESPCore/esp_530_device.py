"""
Implementation specifics for ESP devices with the firmware 5.3.x.
"""

from ..constants import TIMEZONES_SINCE_5_3
from .esp_520_device import ESP520Device


class ESP530Device(ESP520Device):
    """
    A class to control ESP devices with the firmware 5.3.x.
    """

    _timezones: frozenset[str] = ESP520Device._timezones | frozenset(TIMEZONES_SINCE_5_3)
