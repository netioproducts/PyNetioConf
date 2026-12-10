"""
ESP530Device, the device class for firmware 5.3.x.
"""

from ..constants import TIMEZONES_SINCE_5_3
from .esp_520_device import ESP520Device


class ESP530Device(ESP520Device):
    """
    Controls a device with firmware 5.3.x, and is the base of the class for newer 5.x firmware.

    Since 5.3.x, `system.set_datetime()` also takes the time zones of TIMEZONES_SINCE_5_3.
    """

    _timezones: frozenset[str] = ESP520Device._timezones | frozenset(TIMEZONES_SINCE_5_3)
