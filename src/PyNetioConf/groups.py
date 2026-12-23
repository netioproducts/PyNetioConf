"""
The groups of a device's methods: `device.outputs`, `device.rules`, `device.protocols.mqtt` and the others. Every method
here calls the method of `NETIODevice` that its docstring names, which also holds the full documentation.
"""

import io
import os
from functools import cached_property
from typing import TYPE_CHECKING, Any
from xml.etree.ElementTree import Element

from .constants import (
    NBUS_DISCOVER_TIMEOUT,
    NbusRole,
    NetworkMode,
    OutputAction,
    OutputPowerUpState,
    PushProtocol,
    SnmpAuthProtocol,
    SnmpPrivProtocol,
    SnmpSecurityLevel,
    TemperatureUnit,
)
from .deprecation import positional_deprecated

if TYPE_CHECKING:
    from .netio_device import NETIODevice


# The public methods of NETIODevice that have no group
TOP_LEVEL = frozenset({"login", "logout", "ping"})


# Every other public method of NETIODevice and the group method that calls it, flat name to grouped name
GROUPED: dict[str, str] = {
    "get_output_state": "outputs.get_state",
    "set_output": "outputs.set",
    "set_outputs_unified": "outputs.set_unified",
    "set_output_action": "outputs.set_action",
    "reset_output": "outputs.reset",
    "short_on_output": "outputs.short_on",
    "toggle_output": "outputs.toggle",
    "set_output_reset_delay": "outputs.set_reset_delay",
    "set_output_power_up_state": "outputs.set_power_up_state",
    "set_output_power_up_interval": "outputs.set_power_up_interval",
    "rename_output": "outputs.rename",
    "set_output_schedule": "outputs.set_schedule",
    "get_output_schedule": "outputs.get_schedule",
    "get_output_schedule_id": "outputs.get_schedule_id",
    "set_output_schedule_state": "outputs.set_schedule_state",
    "set_output_schedule_by_name": "outputs.set_schedule_by_name",
    "get_output_data": "outputs.get_data",
    "get_outputs_data": "outputs.get_all_data",
    "get_output_states": "outputs.get_states",
    "get_outputs_list": "outputs.get_all",
    "set_output_group_id": "outputs.set_group_id",
    "get_output_groups": "outputs.groups.get_all",
    "get_output_group": "outputs.groups.get",
    "set_output_group": "outputs.groups.set",
    "set_output_group_action": "outputs.groups.set_action",
    "switch_output_group": "outputs.groups.switch",
    "set_output_group_schedule": "outputs.groups.set_schedule",
    "set_output_group_schedule_by_name": "outputs.groups.set_schedule_by_name",
    "get_input_list": "inputs.get_all",
    "get_input_data": "inputs.get_data",
    "rename_input": "inputs.rename",
    "set_input_temperature_unit": "inputs.set_temperature_unit",
    "get_global_measurement": "measurement.get_global",
    "reset_power_consumption_counters": "measurement.reset_counters",
    "reset_output_consumption_counter": "measurement.reset_output_counter",
    "reset_global_consumption_counter": "measurement.reset_global_counter",
    "has_nbus": "nbus.supported",
    "detect_nbus_hardware": "nbus.detect_hardware",
    "get_nbus_settings": "nbus.get_settings",
    "set_nbus_settings": "nbus.set_settings",
    "discover_nbus_devices": "nbus.discover",
    "get_nbus_devices": "nbus.get_devices",
    "delete_nbus_device": "nbus.delete_device",
    "locate_nbus_device": "nbus.locate_device",
    "set_nbus_device_order": "nbus.set_device_order",
    "set_nbus_device_group": "nbus.set_device_group",
    "get_nbus_mapping": "nbus.get_mapping",
    "get_rules": "rules.get_all",
    "get_enabled_rules": "rules.get_enabled",
    "get_disabled_rules": "rules.get_disabled",
    "get_rule_by_name": "rules.get",
    "create_rule": "rules.create",
    "set_rule": "rules.set",
    "delete_rule_by_name": "rules.delete",
    "get_watchdogs": "watchdogs.get_all",
    "get_enabled_watchdogs": "watchdogs.get_enabled",
    "get_disabled_watchdogs": "watchdogs.get_disabled",
    "get_watchdog_by_name": "watchdogs.get",
    "create_watchdog": "watchdogs.create",
    "set_watchdog": "watchdogs.set",
    "delete_watchdog_by_name": "watchdogs.delete",
    "get_pabs": "pabs.get_all",
    "get_enabled_pabs": "pabs.get_enabled",
    "get_disabled_pabs": "pabs.get_disabled",
    "get_pab_by_name": "pabs.get",
    "create_pab": "pabs.create",
    "set_pab": "pabs.set",
    "delete_pab_by_name": "pabs.delete",
    "get_schedules": "schedules.get_all",
    "get_active_schedules": "schedules.get_active",
    "get_schedule_names": "schedules.get_names",
    "get_schedule_by_name": "schedules.get",
    "get_schedule_id": "schedules.get_id",
    "create_schedule": "schedules.create",
    "set_schedule": "schedules.set",
    "delete_schedule_by_name": "schedules.delete",
    "delete_schedule": "schedules.delete_by_id",
    "get_users": "users.get_all",
    "get_current_user": "users.get_current",
    "get_user_privileges": "users.get_privileges",
    "set_user_privileges": "users.set_privileges",
    "set_user_privilege": "users.set_privilege",
    "create_user": "users.create",
    "remove_user": "users.remove",
    "change_user_password": "users.change_password",
    "change_password": "users.change_own_password",
    "get_ethernet_settings": "network.get_ethernet_settings",
    "get_ethernet_status": "network.get_ethernet_status",
    "set_ethernet_settings": "network.set_ethernet_settings",
    "get_wifi_settings": "network.get_wifi_settings",
    "get_wifi_status": "network.get_wifi_status",
    "set_wifi_settings": "network.set_wifi_settings",
    "set_wifi_static_address": "network.set_wifi_static_address",
    "get_server_settings": "network.get_server_settings",
    "set_server_settings": "network.set_server_settings",
    "upload_https_private_key": "network.upload_https_private_key",
    "upload_https_certificate": "network.upload_https_certificate",
    "get_version": "system.get_version",
    "get_version_detailed": "system.get_version_detailed",
    "get_version_revision": "system.get_version_revision",
    "get_features": "system.get_features",
    "get_system_info": "system.get_info",
    "get_system_settings": "system.get_settings",
    "set_system_settings": "system.set_settings",
    "rename_device": "system.rename",
    "get_uptime": "system.get_uptime",
    "get_system_datetime": "system.get_datetime",
    "set_system_datetime": "system.set_datetime",
    "set_periodic_restart": "system.set_periodic_restart",
    "locate": "system.locate",
    "system_reset": "system.reset",
    "load_defaults": "system.load_defaults",
    "import_config": "system.import_config",
    "export_config": "system.export_config",
    "get_system_lock": "system.get_lock",
    "get_system_notifications": "system.get_notifications",
    "get_system_log": "system.get_log",
    "clear_system_log": "system.clear_log",
    "update_firmware": "firmware.update",
    "get_firmware_updates_list": "firmware.get_updates",
    "is_update_available": "firmware.is_update_available",
    "update_firmware_online": "firmware.update_online",
    "update_firmware_incl_low_level_online": "firmware.update_online_incl_low_level",
    "get_active_protocols": "protocols.get_active",
    "get_supported_protocols": "protocols.get_supported",
    "get_cloud_state": "protocols.cloud.get_state",
    "set_cloud_state": "protocols.cloud.set_state",
    "set_on_premise": "protocols.cloud.set_on_premise",
    "register_to_cloud": "protocols.cloud.register",
    "remove_from_cloud": "protocols.cloud.remove",
    "get_urlapi_state": "protocols.urlapi.get_state",
    "set_urlapi_state": "protocols.urlapi.set_state",
    "get_modbus_state": "protocols.modbus.get_state",
    "set_modbus_state": "protocols.modbus.set_state",
    "get_mqttflex_state": "protocols.mqtt.get_state",
    "set_mqttflex_state": "protocols.mqtt.set_state",
    "upload_mqtt_client_key": "protocols.mqtt.upload_client_key",
    "upload_mqtt_client_certificate": "protocols.mqtt.upload_client_certificate",
    "upload_mqtt_ca_certificate": "protocols.mqtt.upload_ca_certificate",
    "get_json_api_state": "protocols.json.get_state",
    "set_json_api_state": "protocols.json.set_state",
    "get_json": "protocols.json.read",
    "get_xml_api_state": "protocols.xml.get_state",
    "set_xml_api_state": "protocols.xml.set_state",
    "get_xml": "protocols.xml.read",
    "get_netio_push_api_state": "protocols.push.get_state",
    "set_netio_push_api_state": "protocols.push.set_state",
    "netio_push_api_push_now": "protocols.push.push_now",
    "get_snmp_api_state": "protocols.snmp.get_state",
    "set_snmp_v1_2_api_state": "protocols.snmp.set_v1_2_state",
    "set_snmp_v3_api_state": "protocols.snmp.set_v3_state",
    "get_telnet_api_state": "protocols.telnet.get_state",
    "set_telnet_api_state": "protocols.telnet.set_state",
}


class _Group:
    """The base of the groups: holds the device whose methods a group calls."""

    def __init__(self, device: "NETIODevice") -> None:
        self._device = device


class OutputGroups(_Group):
    """The output groups."""

    def get_all(self) -> list[dict[str, Any]]:
        """
        Lists the output groups. The device has OUTPUT_GROUP_COUNT (4) groups, 1 to 4; nothing creates or deletes
        one. Experimental: output groups came with firmware 5.4.0, which isn't released yet.

        Full documentation: `NETIODevice.get_output_groups`.
        """
        return self._device.get_output_groups()

    def get(self, group_id: int) -> dict[str, Any]:
        """
        Gets an output group's settings. Experimental: output groups came with firmware 5.4.0, which isn't released
        yet.

        Full documentation: `NETIODevice.get_output_group`.
        """
        return self._device.get_output_group(group_id)

    def set(
        self,
        group_id: int,
        name: str | None = None,
        power_up_state: OutputPowerUpState | None = None,
        reset_delay: int | None = None,
        outputs: dict[int, int] | None = None,
    ) -> None:
        """
        Changes an output group's settings. None keeps the value the device has. Experimental: output groups came
        with firmware 5.4.0, which isn't released yet.

        Full documentation: `NETIODevice.set_output_group`.
        """
        self._device.set_output_group(group_id, name, power_up_state, reset_delay, outputs)

    def set_action(self, group_id: int, action: OutputAction) -> None:
        """
        Switches an output group's outputs. OFF and SHORT_OFF switch them at once; ON and SHORT_ON switch them one
        after another, each at its power-up interval after the request. The short actions last the group's reset
        delay from the request, then SHORT_ON switches the outputs off at once and SHORT_OFF on at their intervals
        again. TOGGLE isn't taken for a group. Experimental: output groups came with firmware 5.4.0, which isn't
        released yet.

        Full documentation: `NETIODevice.set_output_group_action`.
        """
        self._device.set_output_group_action(group_id, action)

    def switch(self, group_id: int, state: bool) -> None:
        """
        Switches an output group on or off: outputs.groups.set_action() with ON or OFF. Experimental: output groups
        came with firmware 5.4.0, which isn't released yet.

        Full documentation: `NETIODevice.switch_output_group`.
        """
        self._device.switch_output_group(group_id, state)

    @positional_deprecated("enabled", called="outputs.groups.set_schedule")
    def set_schedule(self, group_id: int, schedule_id: int, *, enabled: bool | None = None) -> None:
        """
        Sets an output group's schedule, which switches the group's outputs while it runs. The outputs' own schedules
        are off while it does, and come back when it stops. Experimental: output groups came with firmware 5.4.0, which
        isn't released yet.

        Full documentation: `NETIODevice.set_output_group_schedule`.
        """
        self._device.set_output_group_schedule(group_id, schedule_id, enabled=enabled)

    @positional_deprecated("enabled", called="outputs.groups.set_schedule_by_name")
    def set_schedule_by_name(self, group_id: int, schedule_name: str, *, enabled: bool | None = None) -> None:
        """
        Sets an output group's schedule by the schedule's name: outputs.groups.set_schedule() with its id.
        Experimental: output groups came with firmware 5.4.0, which isn't released yet.

        Full documentation: `NETIODevice.set_output_group_schedule_by_name`.
        """
        self._device.set_output_group_schedule_by_name(group_id, schedule_name, enabled=enabled)


class Cloud(_Group):
    """NETIO Cloud."""

    def get_state(self) -> dict[str, Any]:
        """
        Gets the state of NETIO Cloud on the device.

        Full documentation: `NETIODevice.get_cloud_state`.
        """
        return self._device.get_cloud_state()

    def set_state(self, state: bool) -> None:
        """
        Enables or disables NETIO Cloud. After disabling a Cloud that was connected, restart the device before enabling
        it again: firmware 5.4.0 doesn't handle the Cloud enabled again without a restart.

        Full documentation: `NETIODevice.set_cloud_state`.
        """
        self._device.set_cloud_state(state)

    def set_on_premise(self, url: str) -> None:
        """
        Sets an on-premise NETIO Cloud server for the device, then waits CLOUD_ACTION_COMMUNICATION_DELAY (3) seconds,
        about the time the device takes to contact it; it doesn't check that it did (5.x).

        Full documentation: `NETIODevice.set_on_premise`.
        """
        self._device.set_on_premise(url)

    def register(self, token: str) -> None:
        """
        Registers the device to NETIO Cloud, then waits CLOUD_ACTION_COMMUNICATION_DELAY (3) seconds, about the time
        the device takes to contact it; it doesn't check that it did (5.x).

        Full documentation: `NETIODevice.register_to_cloud`.
        """
        self._device.register_to_cloud(token)

    def remove(self) -> None:
        """
        Removes the device from NETIO Cloud, as the web interface's "Remove device" button does. NETIO Cloud has to be
        enabled and MQTT and Netio Push disabled, and the Cloud disabled afterwards: firmware 5.4.0 doesn't handle a
        Cloud left enabled after a remove.

        Full documentation: `NETIODevice.remove_from_cloud`.
        """
        self._device.remove_from_cloud()


class UrlApi(_Group):
    """The URL API."""

    def get_state(self) -> dict[str, Any]:
        """
        Gets the URL API's settings.

        Full documentation: `NETIODevice.get_urlapi_state`.
        """
        return self._device.get_urlapi_state()

    @positional_deprecated("write_enable", "write_password", called="protocols.urlapi.set_state")
    def set_state(
        self,
        protocol_enabled: bool | None = None,
        *,
        write_enable: bool | None = None,
        write_password: str | None = None,
    ) -> None:
        """
        Sets the URL API's settings. None keeps the value the device has on 5.x; firmware 2.x to 4.x needs every
        argument.

        Full documentation: `NETIODevice.set_urlapi_state`.
        """
        self._device.set_urlapi_state(protocol_enabled, write_enable=write_enable, write_password=write_password)


class Modbus(_Group):
    """Modbus/TCP."""

    def get_state(self) -> dict[str, Any]:
        """
        Gets the Modbus API's settings.

        Full documentation: `NETIODevice.get_modbus_state`.
        """
        return self._device.get_modbus_state()

    @positional_deprecated("ip_filter_enabled", "ip_from", "ip_to", called="protocols.modbus.set_state")
    def set_state(
        self,
        protocol_enabled: bool | None = None,
        port: int | None = None,
        *,
        ip_filter_enabled: bool | None = None,
        ip_from: str | None = None,
        ip_to: str | None = None,
    ) -> None:
        """
        Sets the Modbus API's settings. None keeps the value the device has on 5.x; firmware 2.x to 4.x needs
        protocol_enabled, and takes port 502 and the IP filter off for None.

        Full documentation: `NETIODevice.set_modbus_state`.
        """
        self._device.set_modbus_state(
            protocol_enabled, port, ip_filter_enabled=ip_filter_enabled, ip_from=ip_from, ip_to=ip_to
        )


class Mqtt(_Group):
    """MQTT Flex."""

    def get_state(self) -> dict[str, Any]:
        """
        Gets whether MQTT is enabled and its configuration.

        Full documentation: `NETIODevice.get_mqttflex_state`.
        """
        return self._device.get_mqttflex_state()

    def set_state(self, state: bool | None = None, config: dict[str, Any] | None = None) -> None:
        """
        Enables or disables MQTT and sets its configuration. None keeps what the device has.

        Full documentation: `NETIODevice.set_mqttflex_state`.
        """
        self._device.set_mqttflex_state(state, config)

    def upload_client_key(self, key: str) -> None:
        """
        Uploads the private key of the device's MQTT client certificate, used when clientcert is true. Upload it with
        MQTT disabled.

        Full documentation: `NETIODevice.upload_mqtt_client_key`.
        """
        self._device.upload_mqtt_client_key(key)

    def upload_client_certificate(self, cert: str) -> None:
        """
        Uploads the device's MQTT client certificate, used when clientcert is true. Upload it with MQTT disabled.

        Full documentation: `NETIODevice.upload_mqtt_client_certificate`.
        """
        self._device.upload_mqtt_client_certificate(cert)

    def upload_ca_certificate(self, ca: str) -> None:
        """
        Uploads the CA certificate the device checks its MQTT broker against when clientcert is true. Upload it with
        MQTT disabled.

        Full documentation: `NETIODevice.upload_mqtt_ca_certificate`.
        """
        self._device.upload_mqtt_ca_certificate(ca)


class JsonApi(_Group):
    """The JSON API."""

    def get_state(self) -> dict[str, Any]:
        """
        Gets the JSON API's settings.

        Full documentation: `NETIODevice.get_json_api_state`.
        """
        return self._device.get_json_api_state()

    @positional_deprecated("read_enable", "write_enable", "read_auth", "write_auth", called="protocols.json.set_state")
    def set_state(
        self,
        protocol_enabled: bool | None = None,
        *,
        read_enable: bool | None = None,
        write_enable: bool | None = None,
        read_auth: tuple[str, str] | None = None,
        write_auth: tuple[str, str] | None = None,
    ) -> None:
        """
        Sets the JSON API's settings. None keeps the value the device has; firmware 2.x to 4.x needs
        protocol_enabled.

        Full documentation: `NETIODevice.set_json_api_state`.
        """
        self._device.set_json_api_state(
            protocol_enabled,
            read_enable=read_enable,
            write_enable=write_enable,
            read_auth=read_auth,
            write_auth=write_auth,
        )

    def read(self, json_auth: tuple[str, str]) -> dict[str, Any]:
        """
        Reads the device's status through the JSON API, on firmware older than 5.1.0.

        Full documentation: `NETIODevice.get_json`.
        """
        return self._device.get_json(json_auth)


class XmlApi(_Group):
    """The XML API."""

    def get_state(self) -> dict[str, Any]:
        """
        Gets the XML API's settings.

        Full documentation: `NETIODevice.get_xml_api_state`.
        """
        return self._device.get_xml_api_state()

    @positional_deprecated("read_enable", "write_enable", "read_auth", "write_auth", called="protocols.xml.set_state")
    def set_state(
        self,
        protocol_enabled: bool | None = None,
        *,
        read_enable: bool | None = None,
        write_enable: bool | None = None,
        read_auth: tuple[str, str] | None = None,
        write_auth: tuple[str, str] | None = None,
    ) -> None:
        """
        Sets the XML API's settings. None keeps the value the device has on 5.x; firmware 2.x to 4.x needs every
        argument.

        Full documentation: `NETIODevice.set_xml_api_state`.
        """
        self._device.set_xml_api_state(
            protocol_enabled,
            read_enable=read_enable,
            write_enable=write_enable,
            read_auth=read_auth,
            write_auth=write_auth,
        )

    def read(self, xml_auth: tuple[str, str]) -> Element:
        """
        Reads the device's status through the XML API, on firmware older than 5.1.0.

        Full documentation: `NETIODevice.get_xml`.
        """
        return self._device.get_xml(xml_auth)


class NetioPush(_Group):
    """Netio Push."""

    def get_state(self) -> dict[str, Any]:
        """
        Gets Netio Push's settings.

        Full documentation: `NETIODevice.get_netio_push_api_state`.
        """
        return self._device.get_netio_push_api_state()

    def set_state(
        self,
        protocol_enabled: bool | None = None,
        url: str | None = None,
        push_protocol: PushProtocol | str | None = None,
        delta: int | None = None,
        period: int | None = None,
    ) -> None:
        """
        Sets Netio Push's settings. None keeps the value the device has; firmware 2.x to 4.x needs protocol_enabled.
        The device executes the receiver's reply as JSON API commands, also with the JSON API disabled.

        Full documentation: `NETIODevice.set_netio_push_api_state`.
        """
        self._device.set_netio_push_api_state(protocol_enabled, url, push_protocol, delta, period)

    def push_now(self) -> None:
        """
        Makes the device push its status now (firmware 2.x to 4.x).

        Full documentation: `NETIODevice.netio_push_api_push_now`.
        """
        self._device.netio_push_api_push_now()


class Snmp(_Group):
    """SNMP."""

    def get_state(self) -> dict[str, Any]:
        """
        Gets the SNMP settings.

        Full documentation: `NETIODevice.get_snmp_api_state`.
        """
        return self._device.get_snmp_api_state()

    def set_v1_2_state(
        self,
        protocol_enabled: bool | None = None,
        location: str | None = None,
        community_read: str | None = None,
        community_write: str | None = None,
    ) -> None:
        """
        Sets SNMP to version 1 and 2c, with its settings. None keeps the value the device has; firmware 2.x to 4.x
        needs protocol_enabled.

        Full documentation: `NETIODevice.set_snmp_v1_2_api_state`.
        """
        self._device.set_snmp_v1_2_api_state(protocol_enabled, location, community_read, community_write)

    def set_v3_state(
        self,
        protocol_enabled: bool | None = None,
        location: str | None = None,
        security_name: str | None = None,
        security_level: SnmpSecurityLevel | str | None = None,
        auth_protocol: SnmpAuthProtocol | str | None = None,
        auth_key: str | None = None,
        priv_protocol: SnmpPrivProtocol | str | None = None,
        priv_key: str | None = None,
    ) -> None:
        """
        Sets SNMP to version 3, with its settings. None keeps the value the device has; firmware 2.x to 4.x needs
        protocol_enabled.

        Full documentation: `NETIODevice.set_snmp_v3_api_state`.
        """
        self._device.set_snmp_v3_api_state(
            protocol_enabled, location, security_name, security_level, auth_protocol, auth_key, priv_protocol, priv_key
        )


class Telnet(_Group):
    """The Telnet API."""

    def get_state(self) -> dict[str, Any]:
        """
        Gets the Telnet API's settings.

        Full documentation: `NETIODevice.get_telnet_api_state`.
        """
        return self._device.get_telnet_api_state()

    @positional_deprecated(
        "read_enabled", "read_auth", "write_enabled", "write_auth", called="protocols.telnet.set_state"
    )
    def set_state(
        self,
        protocol_enabled: bool | None = None,
        port: int | None = None,
        *,
        read_enabled: bool | None = None,
        read_auth: tuple[str, str] | None = None,
        write_enabled: bool | None = None,
        write_auth: tuple[str, str] | None = None,
    ) -> None:
        """
        Sets the Telnet API's settings. None keeps the value the device has; firmware 2.x to 4.x needs
        protocol_enabled.

        Full documentation: `NETIODevice.set_telnet_api_state`.
        """
        self._device.set_telnet_api_state(
            protocol_enabled,
            port,
            read_enabled=read_enabled,
            read_auth=read_auth,
            write_enabled=write_enabled,
            write_auth=write_auth,
        )


class Outputs(_Group):
    """Output control, output configuration and, under `groups`, the output groups."""

    @cached_property
    def groups(self) -> OutputGroups:
        """The output groups."""
        return OutputGroups(self._device)

    def get_state(self, output_id: int) -> bool:
        """
        Gets whether an output is on.

        Full documentation: `NETIODevice.get_output_state`.
        """
        return self._device.get_output_state(output_id)

    def set(self, output_id: int, state: bool) -> None:
        """
        Switches an output on or off.

        Full documentation: `NETIODevice.set_output`.
        """
        self._device.set_output(output_id, state)

    def set_unified(self, state: bool) -> None:
        """
        Switches all outputs on or off, on an NBUS master its clients' outputs too.

        Full documentation: `NETIODevice.set_outputs_unified`.
        """
        self._device.set_outputs_unified(state)

    def set_action(self, output_id: int, action: OutputAction) -> None:
        """
        Controls an output: switches it on or off, toggles it, or switches it for its reset delay (short on, short off).
        outputs.set(), outputs.reset(), outputs.short_on() and outputs.toggle() do the same for one action each.

        Full documentation: `NETIODevice.set_output_action`.
        """
        self._device.set_output_action(output_id, action)

    def reset(self, output_id: int) -> None:
        """
        Resets the output: switches it off for its reset delay, then on again (short off).

        Full documentation: `NETIODevice.reset_output`.
        """
        self._device.reset_output(output_id)

    def short_on(self, output_id: int) -> None:
        """
        Switches the output on for its reset delay, then off again (short on).

        Full documentation: `NETIODevice.short_on_output`.
        """
        self._device.short_on_output(output_id)

    def toggle(self, output_id: int) -> None:
        """
        Switches the output to the opposite state.

        Full documentation: `NETIODevice.toggle_output`.
        """
        self._device.toggle_output(output_id)

    def set_reset_delay(self, output_id: int, reset_delay: int) -> None:
        """
        Sets how long outputs.reset() and outputs.short_on() keep the output switched (resetDelay in
        outputs.get_data()).

        Full documentation: `NETIODevice.set_output_reset_delay`.
        """
        self._device.set_output_reset_delay(output_id, reset_delay)

    def set_power_up_state(self, output_id: int, state: OutputPowerUpState) -> None:
        """
        Sets the state the output takes when the device powers up after a power loss (default in outputs.get_data()).
        A restart of the device keeps the outputs as they are.

        Full documentation: `NETIODevice.set_output_power_up_state`.
        """
        self._device.set_output_power_up_state(output_id, state)

    def set_power_up_interval(self, output_id: int, power_up_interval: int) -> None:
        """
        Sets the output's power-up interval (powerUpInterval in outputs.get_data(), "Output PowerUp interval" on the
        web interface).

        Full documentation: `NETIODevice.set_output_power_up_interval`.
        """
        self._device.set_output_power_up_interval(output_id, power_up_interval)

    def rename(self, output_id: int, output_name: str) -> None:
        """
        Renames an output.

        Full documentation: `NETIODevice.rename_output`.
        """
        self._device.rename_output(output_id, output_name)

    @positional_deprecated("enabled", called="outputs.set_schedule")
    def set_schedule(self, output_id: int, schedule_id: int, *, enabled: bool | None = None) -> None:
        """
        Sets the schedule an output follows, by the schedule's id, and whether it follows it.

        Full documentation: `NETIODevice.set_output_schedule`.
        """
        self._device.set_output_schedule(output_id, schedule_id, enabled=enabled)

    def get_schedule(self, output_id: int) -> dict[str, Any]:
        """
        Gets the schedule an output follows and whether it follows it.

        Full documentation: `NETIODevice.get_output_schedule`.
        """
        return self._device.get_output_schedule(output_id)

    def get_schedule_id(self, output_id: int) -> int:
        """
        Gets the id of the schedule an output follows.

        Full documentation: `NETIODevice.get_output_schedule_id`.
        """
        return self._device.get_output_schedule_id(output_id)

    def set_schedule_state(self, output_id: int, schedule_enabled: bool) -> None:
        """
        Sets whether an output follows its schedule.

        Full documentation: `NETIODevice.set_output_schedule_state`.
        """
        self._device.set_output_schedule_state(output_id, schedule_enabled)

    @positional_deprecated("enabled", called="outputs.set_schedule_by_name")
    def set_schedule_by_name(self, output_id: int, schedule_name: str, *, enabled: bool | None = None) -> None:
        """
        Sets the schedule an output follows, by the schedule's name, and whether it follows it.

        Full documentation: `NETIODevice.set_output_schedule_by_name`.
        """
        self._device.set_output_schedule_by_name(output_id, schedule_name, enabled=enabled)

    def get_data(self, output_id: int) -> dict[str, Any]:
        """
        Gets an output's configuration. Its state and measurements are in outputs.get_all_data().

        Full documentation: `NETIODevice.get_output_data`.
        """
        return self._device.get_output_data(output_id)

    def get_all_data(self) -> list[dict[str, Any]]:
        """
        Gets the state and measurements of every output, on an NBUS master its clients' outputs too.

        Full documentation: `NETIODevice.get_outputs_data`.
        """
        return self._device.get_outputs_data()

    def get_states(self) -> list[tuple[int, bool]]:
        """
        Gets whether each output is on.

        Full documentation: `NETIODevice.get_output_states`.
        """
        return self._device.get_output_states()

    def get_all(self) -> list[dict[str, Any]]:
        """
        Lists the outputs with their types and schedules, on an NBUS master its clients' outputs too. Their states
        are in outputs.get_states().

        Full documentation: `NETIODevice.get_outputs_list`.
        """
        return self._device.get_outputs_list()

    def set_group_id(self, output_id: int, group_id: int) -> None:
        """
        Puts an output into a group, or takes it out of every group with 0 (groupId in outputs.get_data()). Its
        power-up interval stays. Experimental: output groups came with firmware 5.4.0, which isn't released yet.

        Full documentation: `NETIODevice.set_output_group_id`.
        """
        self._device.set_output_group_id(output_id, group_id)


class Inputs(_Group):
    """The inputs."""

    def get_all(self) -> dict[str, Any]:
        """
        Gets the device's inputs, on an NBUS master its clients' inputs too.

        Full documentation: `NETIODevice.get_input_list`.
        """
        return self._device.get_input_list()

    def get_data(self, input_id: int) -> dict[str, Any]:
        """
        Gets one input.

        Full documentation: `NETIODevice.get_input_data`.
        """
        return self._device.get_input_data(input_id)

    def rename(self, input_id: int, name: str) -> None:
        """
        Renames an input (name in inputs.get_data()).

        Full documentation: `NETIODevice.rename_input`.
        """
        self._device.rename_input(input_id, name)

    def set_temperature_unit(self, input_id: int, unit: TemperatureUnit) -> None:
        """
        Sets the unit the input's temperature is reported in (temperatureUnit in inputs.get_data()).

        Full documentation: `NETIODevice.set_input_temperature_unit`.
        """
        self._device.set_input_temperature_unit(input_id, unit)


class Measurement(_Group):
    """The device's measurement and the consumption counters."""

    def get_global(self) -> dict[str, Any]:
        """
        Gets the device's measurements of all outputs together.

        Full documentation: `NETIODevice.get_global_measurement`.
        """
        return self._device.get_global_measurement()

    def reset_counters(self) -> None:
        """
        Resets the consumption counters of every metered output. An NBUS master's clients' outputs are left out: the
        firmware can't reset their counters from the master.

        Full documentation: `NETIODevice.reset_power_consumption_counters`.
        """
        self._device.reset_power_consumption_counters()

    def reset_output_counter(self, output_id: int) -> None:
        """
        Resets one output's consumption counters. The firmware can't reset an NBUS client's output from the master.

        Full documentation: `NETIODevice.reset_output_consumption_counter`.
        """
        self._device.reset_output_consumption_counter(output_id)

    def reset_global_counter(self) -> None:
        """
        Resets the consumption counter of all outputs together (energy and reverseEnergy in
        measurement.get_global()). The outputs' own counters stay; measurement.reset_counters() resets those.

        Full documentation: `NETIODevice.reset_global_consumption_counter`.
        """
        self._device.reset_global_consumption_counter()


class Nbus(_Group):
    """The NBUS line."""

    def supported(self) -> bool:
        """
        Checks whether the device has NBUS: firmware 5.4.0 or newer, a device made with it, and a hardware detection
        that found the line, as the web interface decides. Experimental: NBUS came with firmware 5.4.0, which isn't
        released yet.

        Full documentation: `NETIODevice.has_nbus`.
        """
        return self._device.has_nbus()

    def detect_hardware(self) -> bool | None:
        """
        Asks the device to detect whether its line input carries an NBUS line, and returns the answer it keeps.
        Experimental: NBUS came with firmware 5.4.0, which isn't released yet.

        Full documentation: `NETIODevice.detect_nbus_hardware`.
        """
        return self._device.detect_nbus_hardware()

    def get_settings(self) -> dict[str, Any]:
        """
        Gets the NBUS settings. Experimental: NBUS came with firmware 5.4.0, which isn't released yet.

        Full documentation: `NETIODevice.get_nbus_settings`.
        """
        return self._device.get_nbus_settings()

    @positional_deprecated("enabled", "role", called="nbus.set_settings")
    def set_settings(self, *, enabled: bool | None = None, role: NbusRole | None = None) -> None:
        """
        Enables or disables NBUS and sets the device's role on the line. None keeps the value the device has. Making
        a master an enabled slave drops its clients with their outputs and inputs. Experimental: NBUS came with
        firmware 5.4.0, which isn't released yet.

        Full documentation: `NETIODevice.set_nbus_settings`.
        """
        self._device.set_nbus_settings(enabled=enabled, role=role)

    def discover(self, timeout: float = NBUS_DISCOVER_TIMEOUT) -> list[dict[str, Any]]:
        """
        Calls the devices with NBUS disabled onto the line, searches the line for devices, adds the new ones to the
        device list with their outputs and inputs, and waits until they have reported them. Every device found becomes
        an enabled slave of this master, one with NBUS disabled that heard the call too, so don't discover on a line
        with devices that aren't to be its clients. Experimental: NBUS came with firmware 5.4.0, which isn't released
        yet.

        Full documentation: `NETIODevice.discover_nbus_devices`.
        """
        return self._device.discover_nbus_devices(timeout)

    def get_devices(self) -> list[dict[str, Any]]:
        """
        Lists the devices of the line a master runs: the master itself first, then its clients in line order.
        Experimental: NBUS came with firmware 5.4.0, which isn't released yet.

        Full documentation: `NETIODevice.get_nbus_devices`.
        """
        return self._device.get_nbus_devices()

    def delete_device(self, device_sn: str) -> None:
        """
        Removes a client from the master's list, with its outputs and inputs, and moves the outputs of the clients
        behind it up. The client isn't told and stays a slave, so a later discover adds it back. Experimental: NBUS
        came with firmware 5.4.0, which isn't released yet.

        Full documentation: `NETIODevice.delete_nbus_device`.
        """
        self._device.delete_nbus_device(device_sn)

    def locate_device(self, device_sn: str) -> None:
        """
        Makes a client's LED blink for 60 seconds. Experimental: NBUS came with firmware 5.4.0, which isn't released
        yet.

        Full documentation: `NETIODevice.locate_nbus_device`.
        """
        self._device.locate_nbus_device(device_sn)

    def set_device_order(self, device_sns: list[str]) -> None:
        """
        Puts the clients in a new order; the master itself stays first in the device list. Their outputs move with them
        and get new ids, keeping their names, groups, schedules and delays; rules, PABs, watchdogs and the inputs don't
        follow. Experimental: NBUS came with firmware 5.4.0, which isn't released yet.

        Full documentation: `NETIODevice.set_nbus_device_order`.
        """
        self._device.set_nbus_device_order(device_sns)

    def set_device_group(self, device_sn: str, group_id: int) -> None:
        """
        Puts every output of a listed device, a client or the master itself, into an output group of the master, or
        takes them out of every group with 0 (groupId in outputs.get_data()). A client's own groups stay. Experimental:
        NBUS came with firmware 5.4.0, which isn't released yet.

        Full documentation: `NETIODevice.set_nbus_device_group`.
        """
        self._device.set_nbus_device_group(device_sn, group_id)

    def get_mapping(self) -> list[dict[str, Any]]:
        """
        Maps the master's outputs to its clients'. Experimental: NBUS came with firmware 5.4.0, which isn't released
        yet.

        Full documentation: `NETIODevice.get_nbus_mapping`.
        """
        return self._device.get_nbus_mapping()


class Rules(_Group):
    """The rules."""

    def get_all(self) -> list[dict[str, Any]]:
        """
        Lists the rules, enabled or disabled.

        Full documentation: `NETIODevice.get_rules`.
        """
        return self._device.get_rules()

    def get_enabled(self) -> list[dict[str, Any]]:
        """
        Lists the enabled rules.

        Full documentation: `NETIODevice.get_enabled_rules`.
        """
        return self._device.get_enabled_rules()

    def get_disabled(self) -> list[dict[str, Any]]:
        """
        Lists the disabled rules.

        Full documentation: `NETIODevice.get_disabled_rules`.
        """
        return self._device.get_disabled_rules()

    def get(self, rule_name: str) -> dict[str, Any]:
        """
        Gets a rule by its name.

        Full documentation: `NETIODevice.get_rule_by_name`.
        """
        return self._device.get_rule_by_name(rule_name)

    @positional_deprecated("enable", flag_first=True, called="rules.create")
    def create(self, name: str, config: dict[str, Any], *, enable: bool) -> None:
        """
        Creates a rule. Returns once the device lists it, at least BLOCK_CREATE_SETTLE (1) second after the device's
        answer.

        Full documentation: `NETIODevice.create_rule`.
        """
        self._device.create_rule(name, config, enable=enable)

    @positional_deprecated("enabled", "config", called="rules.set")
    def set(self, name: str, *, enabled: bool | None = None, config: dict[str, Any] | None = None) -> None:
        """
        Changes an existing rule: enables or disables it, or replaces its configuration. None keeps the value the
        device has. A rule can't be renamed.

        Full documentation: `NETIODevice.set_rule`.
        """
        self._device.set_rule(name, enabled=enabled, config=config)

    def delete(self, name: str) -> None:
        """
        Deletes a rule by its name, and returns once the device no longer lists it. The firmware up to 5.4.0 doesn't
        handle a delete within about 10 s of the rule's last change or action, or of another delete.

        Full documentation: `NETIODevice.delete_rule_by_name`.
        """
        self._device.delete_rule_by_name(name)


class Watchdogs(_Group):
    """The watchdogs."""

    def get_all(self) -> list[dict[str, Any]]:
        """
        Lists the watchdogs, enabled or disabled.

        Full documentation: `NETIODevice.get_watchdogs`.
        """
        return self._device.get_watchdogs()

    def get_enabled(self) -> list[dict[str, Any]]:
        """
        Lists the enabled watchdogs.

        Full documentation: `NETIODevice.get_enabled_watchdogs`.
        """
        return self._device.get_enabled_watchdogs()

    def get_disabled(self) -> list[dict[str, Any]]:
        """
        Lists the disabled watchdogs.

        Full documentation: `NETIODevice.get_disabled_watchdogs`.
        """
        return self._device.get_disabled_watchdogs()

    def get(self, watchdog_name: str) -> dict[str, Any]:
        """
        Gets a watchdog by its name.

        Full documentation: `NETIODevice.get_watchdog_by_name`.
        """
        return self._device.get_watchdog_by_name(watchdog_name)

    @positional_deprecated("enable", flag_first=True, called="watchdogs.create")
    def create(self, name: str, config: dict[str, Any], *, enable: bool) -> None:
        """
        Creates a watchdog. Returns once the device lists it, at least BLOCK_CREATE_SETTLE (1) second after the
        device's answer.

        Full documentation: `NETIODevice.create_watchdog`.
        """
        self._device.create_watchdog(name, config, enable=enable)

    @positional_deprecated("enabled", "config", called="watchdogs.set")
    def set(self, name: str, *, enabled: bool | None = None, config: dict[str, Any] | None = None) -> None:
        """
        Changes an existing watchdog: enables or disables it, or replaces its configuration. None keeps the value the
        device has. A watchdog can't be renamed.

        Full documentation: `NETIODevice.set_watchdog`.
        """
        self._device.set_watchdog(name, enabled=enabled, config=config)

    def delete(self, name: str) -> None:
        """
        Deletes a watchdog by its name, and returns once the device no longer lists it. The firmware up to 5.4.0
        doesn't handle a delete within about 10 s of the watchdog's last change or action, or of another delete.

        Full documentation: `NETIODevice.delete_watchdog_by_name`.
        """
        self._device.delete_watchdog_by_name(name)


class Pabs(_Group):
    """The PABs."""

    def get_all(self) -> list[dict[str, Any]]:
        """
        Lists the PABs, enabled or disabled.

        Full documentation: `NETIODevice.get_pabs`.
        """
        return self._device.get_pabs()

    def get_enabled(self) -> list[dict[str, Any]]:
        """
        Lists the enabled PABs.

        Full documentation: `NETIODevice.get_enabled_pabs`.
        """
        return self._device.get_enabled_pabs()

    def get_disabled(self) -> list[dict[str, Any]]:
        """
        Lists the disabled PABs.

        Full documentation: `NETIODevice.get_disabled_pabs`.
        """
        return self._device.get_disabled_pabs()

    def get(self, pab_name: str) -> dict[str, Any]:
        """
        Gets a PAB by its name.

        Full documentation: `NETIODevice.get_pab_by_name`.
        """
        return self._device.get_pab_by_name(pab_name)

    @positional_deprecated("enable", flag_first=True, called="pabs.create")
    def create(self, name: str, config: dict[str, Any], *, enable: bool) -> None:
        """
        Creates a PAB. Returns once the device lists it, at least BLOCK_CREATE_SETTLE (1) second after the device's
        answer.

        Full documentation: `NETIODevice.create_pab`.
        """
        self._device.create_pab(name, config, enable=enable)

    @positional_deprecated("enabled", "config", called="pabs.set")
    def set(self, name: str, *, enabled: bool | None = None, config: dict[str, Any] | None = None) -> None:
        """
        Changes an existing PAB: enables or disables it, or replaces its configuration. None keeps the value the
        device has. A PAB can't be renamed, and the firmware up to 5.4.0 doesn't handle a change of its "source": delete
        the PAB and create it again instead.

        Full documentation: `NETIODevice.set_pab`.
        """
        self._device.set_pab(name, enabled=enabled, config=config)

    def delete(self, pab_name: str) -> None:
        """
        Deletes a PAB by its name, and returns once the device no longer lists it. The firmware up to 5.4.0 doesn't
        handle a delete within about 10 s of the PAB's last change, or of another delete.

        Full documentation: `NETIODevice.delete_pab_by_name`.
        """
        self._device.delete_pab_by_name(pab_name)


class Schedules(_Group):
    """The schedules."""

    def get_all(self) -> list[dict[str, Any]]:
        """
        Lists the schedules.

        Full documentation: `NETIODevice.get_schedules`.
        """
        return self._device.get_schedules()

    def get_active(self) -> list[dict[str, Any]]:
        """
        Gets the schedules that are active now: those with an interval that covers the device's local time, whether or
        not an output uses them.

        Full documentation: `NETIODevice.get_active_schedules`.
        """
        return self._device.get_active_schedules()

    def get_names(self) -> list[str]:
        """
        Lists the schedules' names.

        Full documentation: `NETIODevice.get_schedule_names`.
        """
        return self._device.get_schedule_names()

    def get(self, schedule_name: str) -> dict[str, Any]:
        """
        Gets a schedule by its name.

        Full documentation: `NETIODevice.get_schedule_by_name`.
        """
        return self._device.get_schedule_by_name(schedule_name)

    def get_id(self, schedule_name: str) -> int:
        """
        Gets a schedule's id by its name.

        Full documentation: `NETIODevice.get_schedule_id`.
        """
        return self._device.get_schedule_id(schedule_name)

    def create(self, name: str, intervals: list[dict[str, Any]]) -> None:
        """
        Creates a schedule. Returns once the device lists it, at least BLOCK_CREATE_SETTLE (1) second after the
        device's answer.

        Full documentation: `NETIODevice.create_schedule`.
        """
        self._device.create_schedule(name, intervals)

    def set(self, name: str, intervals: list[dict[str, Any]]) -> None:
        """
        Replaces the intervals of an existing schedule. A schedule can't be renamed. The device stores one interval per
        day, so an interval for several days reads back as one per day.

        Full documentation: `NETIODevice.set_schedule`.
        """
        self._device.set_schedule(name, intervals)

    def delete(self, schedule_name: str) -> None:
        """
        Deletes a schedule by its name. On firmware 5.1.0 and newer it returns once the device no longer lists it.

        Full documentation: `NETIODevice.delete_schedule_by_name`.
        """
        self._device.delete_schedule_by_name(schedule_name)

    def delete_by_id(self, schedule_id: int) -> None:
        """
        Deletes a schedule by its id. On firmware 5.1.0 and newer it returns once the device no longer lists it.

        Full documentation: `NETIODevice.delete_schedule`.
        """
        self._device.delete_schedule(schedule_id)


class Users(_Group):
    """The users and their privileges."""

    def get_all(self) -> dict[str, Any]:
        """
        Gets the users on the device. Firmware 5.4.0 refuses the list to a user with only can_login.

        Full documentation: `NETIODevice.get_users`.
        """
        return self._device.get_users()

    def get_current(self) -> dict[str, Any]:
        """
        Gets the logged-in user's configuration. Firmware 5.x refuses it to a user with only can_login.

        Full documentation: `NETIODevice.get_current_user`.
        """
        return self._device.get_current_user()

    def get_privileges(self, username: str) -> list[str]:
        """
        Gets a user's privileges.

        Full documentation: `NETIODevice.get_user_privileges`.
        """
        return self._device.get_user_privileges(username)

    def set_privileges(self, username: str, privileges: list[str]) -> None:
        """
        Replaces the privileges of an existing user. Requires the can_alter_users privilege.

        Full documentation: `NETIODevice.set_user_privileges`.
        """
        self._device.set_user_privileges(username, privileges)

    def set_privilege(self, username: str, privilege: str, state: bool) -> None:
        """
        Grants or takes away one privilege of an existing user and leaves the others as they are. Requires the
        can_alter_users privilege.

        Full documentation: `NETIODevice.set_user_privilege`.
        """
        self._device.set_user_privilege(username, privilege, state)

    def create(self, username: str, password: str, privileges: list[str] | None = None) -> None:
        """
        Creates a user. On 5.x it returns once users.get_all() lists the new user.

        Full documentation: `NETIODevice.create_user`.
        """
        self._device.create_user(username, password, privileges)

    def remove(self, username: str) -> None:
        """
        Removes a user. Requires the can_alter_users privilege. Log out the user's open sessions first: firmware 5.3.3
        and 5.4.0 don't handle a request from the session of a user that was removed.

        Full documentation: `NETIODevice.remove_user`.
        """
        self._device.remove_user(username)

    def change_password(self, username: str, old_password: str, new_password: str) -> None:
        """
        Changes the password of a user. Requires the can_alter_users privilege. When the user is the logged-in one,
        the password the device object uses to log in again is changed as well.

        Full documentation: `NETIODevice.change_user_password`.
        """
        self._device.change_user_password(username, old_password, new_password)

    def change_own_password(self, new_password: str) -> None:
        """
        Changes the password of the logged-in user, and the password the device object uses to log in again
        after a dropped connection. On 5.x firmware the user needs the can_alter_users privilege.

        Full documentation: `NETIODevice.change_password`.
        """
        self._device.change_password(new_password)


class Network(_Group):
    """Ethernet, Wi-Fi, the web server and its HTTPS key and certificate."""

    def get_ethernet_settings(self) -> dict[str, Any]:
        """
        Gets the Ethernet settings.

        Full documentation: `NETIODevice.get_ethernet_settings`.
        """
        return self._device.get_ethernet_settings()

    def get_ethernet_status(self) -> dict[str, Any]:
        """
        Gets the state of the Ethernet connection.

        Full documentation: `NETIODevice.get_ethernet_status`.
        """
        return self._device.get_ethernet_status()

    def set_ethernet_settings(
        self,
        network_mode: NetworkMode | str | None = None,
        ip: str | None = None,
        netmask: str | None = None,
        gateway: str | None = None,
        dns: str | None = None,
    ) -> None:
        """
        Sets the Ethernet settings, DHCP or a static address, and the device restarts on the change. None keeps the
        value the device has; switching from DHCP to a static address needs ip, netmask and gateway.

        Full documentation: `NETIODevice.set_ethernet_settings`.
        """
        self._device.set_ethernet_settings(network_mode, ip, netmask, gateway, dns)

    def get_wifi_settings(self) -> dict[str, Any]:
        """
        Gets the device's Wi-Fi settings.

        Full documentation: `NETIODevice.get_wifi_settings`.
        """
        return self._device.get_wifi_settings()

    def get_wifi_status(self) -> dict[str, Any]:
        """
        Gets the state of the Wi-Fi connection.

        Full documentation: `NETIODevice.get_wifi_status`.
        """
        return self._device.get_wifi_status()

    def set_wifi_settings(self, ssid: str, password: str) -> None:
        """
        Connects the device to a Wi-Fi network.

        Full documentation: `NETIODevice.set_wifi_settings`.
        """
        self._device.set_wifi_settings(ssid, password)

    def set_wifi_static_address(
        self,
        address: str | None = None,
        net_mask: str | None = None,
        gateway: str | None = None,
        dns_server: str | None = None,
        hostname: str | None = None,
    ) -> None:
        """
        Gives the device a static address on its Wi-Fi network. On 5.x None keeps the value the device has, and on
        DHCP address, net_mask and gateway are needed; firmware 2.x to 4.x needs every argument.

        Full documentation: `NETIODevice.set_wifi_static_address`.
        """
        self._device.set_wifi_static_address(address, net_mask, gateway, dns_server, hostname)

    def get_server_settings(self) -> dict[str, Any]:
        """
        Gets which web server the device runs and its ports.

        Full documentation: `NETIODevice.get_server_settings`.
        """
        return self._device.get_server_settings()

    @positional_deprecated(
        "http_enable", "http_port", "https_enable", "https_port", called="network.set_server_settings"
    )
    def set_server_settings(
        self,
        *,
        http_enable: bool | None = None,
        http_port: int | None = None,
        https_enable: bool | None = None,
        https_port: int | None = None,
    ) -> None:
        """
        Sets which web server the device runs, HTTP or HTTPS, and their ports; any change restarts the device. Switch
        to HTTPS only after uploading a key and certificate: without them the device runs no web server at all.

        Full documentation: `NETIODevice.set_server_settings`.
        """
        self._device.set_server_settings(
            http_enable=http_enable, http_port=http_port, https_enable=https_enable, https_port=https_port
        )

    def upload_https_private_key(self, keyfile: str) -> None:
        """
        Uploads the private key of the device's HTTPS server, a PEM file. Upload the matching certificate with
        network.upload_https_certificate() as well.

        Full documentation: `NETIODevice.upload_https_private_key`.
        """
        self._device.upload_https_private_key(keyfile)

    def upload_https_certificate(self, certfile: str) -> None:
        """
        Uploads the certificate of the device's HTTPS server, a PEM file. It has to match the private key uploaded with
        network.upload_https_private_key().

        Full documentation: `NETIODevice.upload_https_certificate`.
        """
        self._device.upload_https_certificate(certfile)


class System(_Group):
    """
    The device itself: versions and information, settings, clock, uptime, locating, restart and defaults,
    configuration files, system lock, notifications and log.
    """

    def get_version(self) -> str:
        """
        Gets the firmware version, such as "5.3.3".

        Full documentation: `NETIODevice.get_version`.
        """
        return self._device.get_version()

    def get_version_detailed(self) -> str:
        """
        Gets the firmware version with its build details.

        Full documentation: `NETIODevice.get_version_detailed`.
        """
        return self._device.get_version_detailed()

    def get_version_revision(self) -> str:
        """
        Gets the revision of the firmware, which identifies its build.

        Full documentation: `NETIODevice.get_version_revision`.
        """
        return self._device.get_version_revision()

    def get_features(self) -> dict[str, Any]:
        """
        Gets the device's features. On 5.x it is the same as system.get_info().

        Full documentation: `NETIODevice.get_features`.
        """
        return self._device.get_features()

    def get_info(self) -> dict[str, Any]:
        """
        Gets the device's information: its serial number, its firmware, and the outputs, inputs and network interfaces
        it has.

        Full documentation: `NETIODevice.get_system_info`.
        """
        return self._device.get_system_info()

    def get_settings(self) -> dict[str, Any]:
        """
        Gets the system settings: the device name, the periodic restart and, on 5.x firmware, the syslog settings,
        the ones system.set_settings() changes.

        Full documentation: `NETIODevice.get_system_settings`.
        """
        return self._device.get_system_settings()

    @positional_deprecated(
        "periodic_restart",
        "restart_period",
        "syslog_enable",
        "syslog_server",
        "syslog_port",
        called="system.set_settings",
    )
    def set_settings(
        self,
        device_name: str | None = None,
        port: int | None = None,
        *,
        periodic_restart: bool | None = None,
        restart_period: int | None = None,
        syslog_enable: bool | None = None,
        syslog_server: str | None = None,
        syslog_port: int | None = None,
    ) -> None:
        """
        Sets the system settings. None keeps the value the device has.

        Full documentation: `NETIODevice.set_system_settings`.
        """
        self._device.set_system_settings(
            device_name,
            port,
            periodic_restart=periodic_restart,
            restart_period=restart_period,
            syslog_enable=syslog_enable,
            syslog_server=syslog_server,
            syslog_port=syslog_port,
        )

    def rename(self, device_name: str) -> None:
        """
        Renames the device. From firmware 5.4.0 the hostname follows the device name: spaces become hyphens, only ASCII
        letters, digits, '-' and '_' are kept, at most 32 characters; a name with nothing usable leaves the hostname as
        it was.

        Full documentation: `NETIODevice.rename_device`.
        """
        self._device.rename_device(device_name)

    def get_uptime(self) -> int:
        """
        Gets how long the device has been running since its last start.

        Full documentation: `NETIODevice.get_uptime`.
        """
        return self._device.get_uptime()

    def get_datetime(self) -> dict[str, Any]:
        """
        Gets the device's clock and its settings.

        Full documentation: `NETIODevice.get_system_datetime`.
        """
        return self._device.get_system_datetime()

    @positional_deprecated("ntp_enabled", "ntp_server", "timezone", "time", called="system.set_datetime")
    def set_datetime(
        self,
        *,
        ntp_enabled: bool | None = None,
        ntp_server: str | None = None,
        timezone: str | None = None,
        time: int | None = None,
    ) -> None:
        """
        Sets the device's clock, time zone and NTP synchronization. None keeps the value the device has, except for
        time: the device needs a time with every change, so None sends the time read just before, which sets the
        clock back by the time between the read and the SET.

        Full documentation: `NETIODevice.set_system_datetime`.
        """
        self._device.set_system_datetime(ntp_enabled=ntp_enabled, ntp_server=ntp_server, timezone=timezone, time=time)

    @positional_deprecated("enable", "restart_period", called="system.set_periodic_restart")
    def set_periodic_restart(self, *, enable: bool | None = None, restart_period: int | None = None) -> None:
        """
        Turns the periodic restart on or off and sets its period: system.set_settings() with these two. None keeps
        the value the device has.

        Full documentation: `NETIODevice.set_periodic_restart`.
        """
        self._device.set_periodic_restart(enable=enable, restart_period=restart_period)

    def locate(self) -> None:
        """
        Blinks the LED on the device for a period of time.

        Full documentation: `NETIODevice.locate`.
        """
        self._device.locate()

    def reset(self) -> None:
        """
        Restarts the device, waits until it is reachable again, about 15 s after the request, and logs in again
        with the same credentials. A reset sent on a connection the device had already dropped is sent again.

        Full documentation: `NETIODevice.system_reset`.
        """
        self._device.system_reset()

    def load_defaults(self) -> None:
        """
        Resets the device to its factory default configuration, which restarts it and resets its network settings: a
        device on Wi-Fi drops off the network. Afterwards the device has only the user admin, with the password admin.

        Full documentation: `NETIODevice.load_defaults`.
        """
        self._device.load_defaults()

    def import_config(self, file: str | os.PathLike[str] | io.BufferedIOBase | io.TextIOBase, **kwargs: Any) -> None:
        """
        Imports a configuration to the device from a JSON file. On 5.x the device restarts with it, and the method
        logs in again once it is back, over HTTPS or HTTP and on the port the configuration sets the web server to.

        Full documentation: `NETIODevice.import_config`.
        """
        self._device.import_config(file, **kwargs)

    def export_config(self, save_file: str | None = None) -> dict[str, Any]:
        """
        Exports the device's configuration, and saves it to a JSON file if one is given.

        Full documentation: `NETIODevice.export_config`.
        """
        return self._device.export_config(save_file)

    def get_lock(self) -> dict[str, Any]:
        """
        Gets the device's system lock, which it sets while it talks to the update server or NETIO Cloud and during a
        firmware update. The lock is for the web interface's dialog: the device still answers other requests.

        Full documentation: `NETIODevice.get_system_lock`.
        """
        return self._device.get_system_lock()

    def get_notifications(self) -> list[dict[str, Any]]:
        """
        Gets the notifications the device shows in its web interface.

        Full documentation: `NETIODevice.get_system_notifications`.
        """
        return self._device.get_system_notifications()

    def get_log(self) -> list[dict[str, Any]]:
        """
        Gets the device's log.

        Full documentation: `NETIODevice.get_system_log`.
        """
        return self._device.get_system_log()

    def clear_log(self) -> None:
        """
        Clears the device's log.

        Full documentation: `NETIODevice.clear_system_log`.
        """
        self._device.clear_system_log()


class Firmware(_Group):
    """Firmware updates."""

    def update(self, file: str | os.PathLike[str] | io.BufferedIOBase) -> "NETIODevice":
        """
        Uploads a firmware package to the device, which updates itself and restarts. Returns the new device object,
        to use in place of this one.

        Full documentation: `NETIODevice.update_firmware`.
        """
        return self._device.update_firmware(file)

    def get_updates(self) -> list[dict[str, Any]]:
        """
        Has the device check the NETIO update server for newer firmware, like "Check for update" in the web interface,
        and waits for the answer, which takes a few seconds. NETIO Cloud doesn't have to be enabled for it.

        Full documentation: `NETIODevice.get_firmware_updates_list`.
        """
        return self._device.get_firmware_updates_list()

    def is_update_available(self) -> bool:
        """
        Has the device check the NETIO update server for newer firmware through firmware.get_updates(), which takes a
        few seconds. The answer is reused for FIRMWARE_LIST_CACHE_TIME (120) seconds, so firmware.update_online() right
        after this doesn't check again.

        Full documentation: `NETIODevice.is_update_available`.
        """
        return self._device.is_update_available()

    @positional_deprecated("include_low_level_system", "version", called="firmware.update_online")
    def update_online(self, *, include_low_level_system: bool = False, version: str | None = None) -> "NETIODevice":
        """
        Updates the device to firmware the NETIO update server offers, like "Update device firmware" in the web
        interface, and waits until the device runs it. Returns the new device object, to use in place of this one.

        Full documentation: `NETIODevice.update_firmware_online`.
        """
        return self._device.update_firmware_online(include_low_level_system=include_low_level_system, version=version)

    def update_online_incl_low_level(self, version: str | None = None) -> "NETIODevice":
        """
        Updates the device and its low-level system (the MCU firmware) to firmware the NETIO update server offers, like
        "Update incl. low-level system" in the web interface. Returns the new device object, to use in place of this
        one. A shortcut for firmware.update_online(include_low_level_system=True), which documents the rest.

        Full documentation: `NETIODevice.update_firmware_incl_low_level_online`.
        """
        return self._device.update_firmware_incl_low_level_online(version)


class Protocols(_Group):
    """The M2M protocols and NETIO Cloud, each under its own name."""

    @cached_property
    def cloud(self) -> Cloud:
        """NETIO Cloud."""
        return Cloud(self._device)

    @cached_property
    def urlapi(self) -> UrlApi:
        """The URL API."""
        return UrlApi(self._device)

    @cached_property
    def modbus(self) -> Modbus:
        """Modbus/TCP."""
        return Modbus(self._device)

    @cached_property
    def mqtt(self) -> Mqtt:
        """MQTT Flex."""
        return Mqtt(self._device)

    @cached_property
    def json(self) -> JsonApi:
        """The JSON API."""
        return JsonApi(self._device)

    @cached_property
    def xml(self) -> XmlApi:
        """The XML API."""
        return XmlApi(self._device)

    @cached_property
    def push(self) -> NetioPush:
        """Netio Push."""
        return NetioPush(self._device)

    @cached_property
    def snmp(self) -> Snmp:
        """SNMP."""
        return Snmp(self._device)

    @cached_property
    def telnet(self) -> Telnet:
        """The Telnet API."""
        return Telnet(self._device)

    def get_active(self) -> list[int]:
        """
        Lists the M2M protocols that are enabled, by their ids: 103 XML, 104 JSON, 105 URL API, 106 Telnet, 107
        Modbus, 108 MQTT, 109 Netio Push and 110 SNMP. NETIO Cloud isn't listed on 5.x.

        Full documentation: `NETIODevice.get_active_protocols`.
        """
        return self._device.get_active_protocols()

    def get_supported(self) -> list[int]:
        """
        Lists the M2M protocols the device has, by the ids protocols.get_active() uses.

        Full documentation: `NETIODevice.get_supported_protocols`.
        """
        return self._device.get_supported_protocols()
