"""
PyNetioConf, a library to control and configure NETIO devices. NetioManager.init_device() connects to a device and
returns its device object, whose methods PyNetioConf.netio_device.NETIODevice documents.
"""

from .NetioManager import NetioManager

__all__ = ["NetioManager"]
