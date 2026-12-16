"""
Implementation specifics for ESP devices with the firmware 2.x.x.
"""

from .. import NetioManager
from .esp_device import ESPDevice


class ESP200Device(ESPDevice):
    """
    A class to control ESP devices with the firmware 2.x.x.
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
