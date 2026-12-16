"""
ESP400Device, the device class for firmware 4.x.
"""

from .. import NetioManager
from .esp_300_device import ESP300Device


class ESP400Device(ESP300Device):
    """
    Controls a device with firmware 4.x.
    """

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        sn_number: str,
        hostname: str,
        *,
        keep_alive: bool = True,
        netio_manager: NetioManager | None = None,
        use_https: bool = False,
        port: int | None = None,
    ):
        super().__init__(
            host,
            username,
            password,
            sn_number,
            hostname,
            keep_alive=keep_alive,
            netio_manager=netio_manager,
            use_https=use_https,
            port=port,
        )
        self.fw_version = self.get_version()
