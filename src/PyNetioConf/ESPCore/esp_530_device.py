"""
Implementation specifics for ESP devices with the firmware 5.3.x.
"""

from .esp_520_device import ESP520Device


class ESP530Device(ESP520Device):
    """
    A class to control ESP devices with the firmware 5.3.x.
    """
