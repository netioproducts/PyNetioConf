# Changelog

All notable changes to PyNetioConf are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses [PEP 440](https://peps.python.org/pep-0440/) version numbers.
Changes up to 0.2.0 are in [CHANGELOG.txt](CHANGELOG.txt), in an older format.

## [Unreleased]

### Added

- `init_device()` takes a keyword `port`, for a device whose web server doesn't listen on port 80 (HTTP) or 443
  (HTTPS). The device object keeps it as `port` and uses it for the WebSocket and for every HTTP request and upload.
  The 5.0.x beta ignores it. A `host` that holds a port, a scheme or a path raises `InvalidParameterValueError`;
  `192.168.1.10:8080` as host worked for the WebSocket before, which breaks code that passed it.
- On firmware 5.1.0 and newer, `set_server_settings()` and `import_config()` follow a change of the port of the web
  server the device runs: the device object logs in on the new port and keeps it in `port`. `set_server_settings()`
  raised `NotImplementedError` for such a change before sending anything, which breaks code that relied on that.
  `load_defaults()` puts a device object that was connected on another port back on port 80.
- The device's methods are also available in groups: `device.outputs.set(1, True)` for `device.set_output(1, True)`,
  `device.rules.create(...)`, `device.protocols.mqtt.set_state(...)`. The groups are `outputs` (with `outputs.groups`),
  `inputs`, `measurement`, `nbus`, `rules`, `watchdogs`, `pabs`, `schedules`, `users`, `network`, `system`, `firmware`
  and `protocols` with one group per protocol. `PyNetioConf.groups.GROUPED` maps every method to its grouped name.
  The methods on the device itself stay; `login()`, `logout()` and `ping()` have no group.
- `set_output_power_up_state(output_id, state)` with an `OutputPowerUpState` from `constants` (`ON`, `OFF`, `LAST`), and
  `set_output_power_up_interval(output_id, power_up_interval)` in milliseconds, on firmware 5.1.0 and newer.
- `reset_global_consumption_counter()` resets the consumption counter of all outputs together on firmware 5.1.0 and
  newer.
- `DeviceError` and `UnauthorizedError` (also a `PermissionError`) are raised on 5.x firmware when the device answers a
  request with an error, with the device's `code`, `message` and the request's `topic`. A refused setter returned as if
  it had succeeded, and a refused getter failed with `KeyError: 'data'`. This breaks code that read a refused reply's
  `status` itself or expected a refused call to return.
- `rename_input(input_id, name)` and `set_input_temperature_unit(input_id, unit)` with a `TemperatureUnit` from
  `constants` (`CELSIUS`, `FAHRENHEIT`), on firmware 5.1.0 and newer. `input_count` is declared on `NETIODevice`, 0 on
  firmware 2.x to 4.x and the 5.0.x beta.
- `set_rule(name, enabled, config)`, `set_pab(name, enabled, config)` and `set_watchdog(name, enabled, config)` change
  an existing rule, PAB or watchdog, `None` keeping what the device has, and `set_schedule(name, intervals)` replaces a
  schedule's intervals, on firmware 5.1.0 and newer. The device doesn't rename any of them.
- `delete_watchdog_by_name(name)` on firmware 5.1.0 and newer.
- `get_system_settings()` returns the device name, the periodic restart and the syslog settings. `set_system_settings`
  takes `syslog_enable`, `syslog_server` and `syslog_port` on firmware 5.1.0 and newer, where a syslog change takes
  effect only after a restart; firmware 2.x to 4.x and the 5.0.x beta raise `NotImplementedError` for them.
- Output groups, on firmware 5.4.0 and newer: `get_output_groups()`, `get_output_group(group_id)`,
  `set_output_group(group_id, name, power_up_state, reset_delay, outputs)`, `set_output_group_id(output_id, group_id)`,
  `set_output_group_action(group_id, action)`, `switch_output_group(group_id, state)`, and a group's schedule with
  `set_output_group_schedule(group_id, schedule_id, enabled)` and `set_output_group_schedule_by_name(group_id,
  schedule_name, enabled)`, with `OUTPUT_GROUP_COUNT` and `SCHEDULE_ID_MAX` in `constants`. Experimental until
  firmware 5.4.0 is released: the first call of each warns with
  `experimental.ExperimentalWarning`, and the methods may change or go. Older firmware raises `FeatureNotSupported`.
  `export_config()` includes the groups as `outGroups` on 5.4.0 and newer.
- NBUS, on firmware 5.4.0 and newer: `has_nbus()`, `detect_nbus_hardware()`, `get_nbus_settings()`,
  `set_nbus_settings(enabled, role)` with an `NbusRole` from `constants`, `discover_nbus_devices(timeout)`,
  `get_nbus_devices()`, `delete_nbus_device(device_sn)`, `locate_nbus_device(device_sn)`,
  `set_nbus_device_order(device_sns)`, `set_nbus_device_group(device_sn, group_id)`, which puts every output of a
  listed device into an output group and raises `DeviceError` (`ConfigNotApplied`) when they aren't in it within 2 s,
  and `get_nbus_mapping()`. `get_nbus_devices()` lists the master itself first, then its clients, each with the
  master's ids of its outputs. The delete, the locate and the order take the clients and raise
  `InvalidParameterValueError` for the device's own serial number; `set_nbus_device_group()` takes it too, for the
  master's own outputs. A serial number is taken in any case. `discover_nbus_devices()` waits past the call the device
  makes first to the devices with NBUS disabled, which join the line as its slaves, and `timeout` bounds the whole
  wait. `detect_nbus_hardware()` asks for the NBUS hardware detection and returns the answer the device keeps, also
  `nbusSupport` in `get_system_info()`; `set_nbus_settings(enabled=True)` raises `FeatureNotSupported` before sending
  while that answer isn't `True`, and `has_nbus()` is `True` only when it is. Experimental until firmware 5.4.0 is
  released, like the output groups. `has_nbus()` returns `False` on older firmware, where the other NBUS methods raise
  `FeatureNotSupported`, and on a 5.4.0 device without NBUS, where the settings and the discover raise it.
- On an NBUS master, the output methods take the clients' outputs, and `set_outputs_unified()` switches them too; the
  input methods take the clients' inputs. `output_count` and `input_count` stay the device's own. An output that has
  left the line since the master's output list was last read is refused by the device, as `DeviceError` or
  `CommunicationError`, not with `InvalidSocketIndex`.
- `remove_from_cloud()` (`protocols.cloud.remove()`) removes the device from NETIO Cloud, as the web interface's
  "Remove device" button does, on firmware 5.1.0 and newer. NETIO Cloud has to be enabled, and MQTT and Netio Push
  disabled. It returns once the device reads as not registered, and raises `CommunicationError` when it doesn't within
  30 s.
- `ProtocolId` in `PyNetioConf.constants` names the M2M protocol ids that `protocols.get_active()` and
  `protocols.get_supported()` return.

### Changed

- `init_device()` raises for an `ssl_*` argument it can't use, instead of taking the device for firmware 4.x:
  `TypeError` for an `ssl_check_hostname` that isn't a bool, an `ssl_cert_reqs` that isn't an `ssl.VerifyMode` or an
  `ssl_ecdh_curve` that isn't a str; `ValueError` for `ssl_keyfile` or `ssl_password` without `ssl_certfile`, an
  unknown curve, or `ssl_check_hostname` True without a certificate check; `ssl.SSLError` or `OSError` for ciphers or
  files that can't be used. This breaks code that passed such arguments: `ssl_check_hostname` and `ssl_cert_reqs` of
  another type were ignored before.
- `ssl_password` without `ssl_keyfile` is the password of a key inside `ssl_certfile`; it was ignored before.
- `NetioManager.init_device()` returns the device object the manager already has for a device it is connected to as
  the same user over the same scheme, in place of a second object and session: for the same host and port, and on
  firmware 5.1.0 and newer for the same device under another address, by its serial number. A changed password logs
  that object in again. Another user still gets an object of their own. This breaks code that relied on two sessions
  of one user through one manager.
- `init_device()` raises `CommunicationError` when the device can't be reached; it raised a bare
  `NotImplementedError`, which breaks code that caught that.
- Device objects on firmware 5.1.0 and newer have the device's serial number in `sn_number`, which was empty.
- A device on firmware 5.3.x gets an `ESP530Device`, a new class between `ESP520Device`, which now serves 5.2.x
  alone, and `ESP540Device`. It is an `ESP520Device` by inheritance; code that compares the exact class breaks.
- `get_firmware_updates_list()`, `is_update_available()` and `update_firmware_online()` follow the device's
  `system/lock` by the events it sends instead of reading it five times a second, so a check for updates sends about
  half the requests.
- The WebSocket connection to 5.x devices is made with `websockets` (15 or newer) instead of `websocket-client`, which
  is no longer a dependency. The methods, their arguments and the `ssl_*` arguments of `init_device()` are unchanged.
  `device.ws` and the `ws_connection` argument of the 5.x device classes are now a
  `PyNetioConf.ESPCore.ws_transport.Connection`, which breaks code that passes or uses a `websocket.WebSocket` there.
  The frame-level debug lines of `websockets` are logged only when `PyNetioConf.ESPCore.ws_transport.frames` is set to
  `DEBUG`.
- The dependencies have minimum versions: `requests` 2.34.2 and `urllib3` 2.8.0.
- On firmware 5.1.0 and newer the pause after each request is 30 ms instead of 35 ms, and uploads on 5.2.x and newer
  pause 0.1 s between chunks instead of 0.3 s. Both pauses grow on Wi-Fi, over HTTPS and with a slow device
  (`WIFI_DELAY_FACTOR`, `HTTPS_DELAY_FACTOR`, `LATENCY_DELAY_STEPS`). Connecting reads the Ethernet and Wi-Fi status,
  two more requests.
- `upload_mqtt_ca_certificate()`, `upload_mqtt_client_certificate()`, `upload_mqtt_client_key()`,
  `upload_https_certificate()` and `upload_https_private_key()` raise `InvalidParameterValueError` before sending a
  file that is empty, larger than 8192 bytes, or not PEM of its kind: certificates, or one unencrypted private key, on
  firmware 5.1.0 and newer. They sent any file, which the device stored.
- `import_config()` raises `InvalidParameterValueError` for a file that isn't a JSON object, or isn't a path or a file
  object, before sending anything, on firmware 5.1.0 and newer. It raised `json.JSONDecodeError`, `TypeError` or
  `AttributeError`, which breaks code that caught those.
- `get_mqttflex_state()` returns `config` as a dict instead of a JSON string, on firmware 5.1.0 and newer, and raises
  `CommunicationError` when the device returns a config that isn't JSON, which it returned as it was. This breaks code
  that parsed the string or expected a string.
- `set_mqttflex_state()` raises `InvalidParameterValueError` before sending a config the firmware doesn't apply or
  handle, and `DeviceError` with the code `ConfigNotApplied` when the device doesn't store the config or stores it
  and doesn't apply it, on firmware 5.1.0 and newer. It sent any config and returned. When the connection drops after
  the config went out, it raises `CommunicationError` instead of sending the config again.
- `create_rule()`, `create_pab()`, `create_watchdog()` and `create_schedule()` raise `InvalidParameterValueError`
  before sending anything for an `enable` that isn't a bool, a name that isn't 1 to 15 bytes as UTF-8 or holds a
  `/`, a config that isn't a dict, lacks a key the firmware needs or is over 1024 bytes as JSON, an interval without
  `from` (0 to 86399), `to` (0 to 86400) or a bool for each day, and an empty interval list, which the firmware up to
  5.4.0 doesn't handle, on firmware 5.1.0 and newer. `set_rule()`, `set_pab()`, `set_watchdog()` and `set_schedule()`
  check the config and the intervals the same way. They sent any value as given. This breaks code that passes, for
  example, `1` as `enable`.
- The same creates return once the device lists the new element and gives it by name, at least 1 s after the device's
  answer, and raise `CommunicationError` when it doesn't within 5 s.
- `set_server_settings()` raises `InvalidParameterValueError` before reading or sending anything when `http_enable` or
  `https_enable` isn't a bool, or a port isn't a whole number from 1 to 65535, on firmware 5.1.0 and newer. A port of
  the server in use raised `NotImplementedError`, a port of the other server was sent and the device refused it, and
  an enable that wasn't a bool chose the server by its truth. This breaks code that passes `0` or `1` as an enable.
- `set_output()`, on every firmware, and on firmware 5.1.0 and newer `set_outputs_unified()`,
  `set_output_schedule_state()`, `set_cloud_state()` and `set_user_privilege()` raise `InvalidParameterValueError`
  before sending anything for a state that isn't a bool. They took any value by its truth, so `set_output(4, "off")`
  switched the output on. This breaks code that passes `0`, `1` or a string as a state.
- `set_system_settings()`, and with it `rename_device()` and `set_periodic_restart()`, raises
  `InvalidParameterValueError` before reading or sending anything, on firmware 5.1.0 and newer, for a device name that
  isn't a string of 1 to 64 characters, a `periodic_restart` or `syslog_enable` that isn't a bool, a restart period
  that isn't a whole number of 10 to 4294967295 minutes, and a syslog server that is neither an IPv4 address nor empty.
  They were sent as given. This breaks code that sets a restart period below 10 minutes or a host name as the syslog
  server. The new constants are `DEVICE_NAME_MAX`, `RESTART_PERIOD_MIN` and `RESTART_PERIOD_MAX`.
- `set_system_datetime()` raises `InvalidParameterValueError` before reading or sending anything, on firmware 5.1.0
  and newer, for an `ntp_enabled` that isn't a bool, an NTP server that isn't a string of at most 128 characters, a
  time that isn't a whole number from 0 to 4294967295, and a time zone the device's firmware doesn't have: the names
  are in the new constants `TIMEZONES` and, from firmware 5.3.0, `TIMEZONES_SINCE_5_3`. They were sent as given, and
  the device kept an unknown time zone without applying it. This breaks code that sets another time zone name.
- `system_reset()` waits until the device has restarted and is reachable again and logs in again, up to 60 s
  (`SYSTEM_RESET_TIMEOUT`, longer on Wi-Fi, over HTTPS and with a slow device); it returned after a fixed 5 s. It
  raises `CommunicationError` when the device didn't restart or didn't come back. A reset on a connection the device
  had dropped is no longer lost. The constant `DEVICE_RESET_GRACE_PERIOD` is gone, which breaks code that imports it.
- `load_defaults()` raises `CommunicationError` when the device comes back with its old users, instead of reporting
  the defaults as loaded. It waits 25 s instead of 15 s before its first login, and keeps trying when the device
  answers that login with an error while it is still loading.
- `get_rule_by_name`, `get_pab_by_name` and `get_watchdog_by_name` return `config` parsed into a dict, the form
  `create_rule`, `create_pab` and `create_watchdog` take. It was the device's JSON string, which breaks code that parsed
  it itself.
- `load_defaults` and `set_server_settings` raise `UnauthorizedError` and `DeviceError` for a refused request instead of
  `PermissionError` and `CommunicationError`. `UnauthorizedError` is a `PermissionError`, so only code catching
  `CommunicationError` for a refusal breaks.
- `set_output_reset_delay` raises `InvalidParameterValueError` for delays outside 100 to 4294967295 ms, the range the
  web interface takes. It took any delay above 0, which breaks code that passes 1 to 99.
- `rename_output` raises `InvalidParameterValueError` when the name isn't a string.
- On firmware 5.1.x, `system_reset()` and `locate()` raise `FeatureNotSupported`. 5.1.x doesn't have the
  `system/reset` and `system/locate` topics, which came with 5.2.0, so the device answered with an error and the methods
  returned as if it had restarted or blinked. This breaks code that calls them on 5.1.x without catching
  `FeatureNotSupported`.
- `export_config()` asks for the `nbus` group on firmware 5.4.0 and newer only, where NBUS came. On 5.2.x and 5.3.x the
  export no longer has an empty `nbus`, which breaks code that reads it there.
- The documentation of every method, the README and the examples are revised. `upload_https_private_key()` and
  `upload_https_certificate()` are documented, including that the device uses a new key and certificate only after a
  restart.
- Messages and log levels changed, which breaks code that matches them. A request on 5.x firmware that gets no reply,
  the first one of a login included, raises `CommunicationError` with the message "No reply from <host> to the <type>
  of <topic>" ("to the <type>" for a request without a topic) instead of "Failed to send request". The messages of
  `InvalidSocketIndex`, which named an output a socket, of `get_json()` and `get_xml()` on firmware 5.1.0 and newer,
  and of `get_firmware_updates_list()` and a refused login ("Cannot log in to the device") on firmware 2.x to 4.x and
  the 5.0.x beta are reworded. A failed read of the JSON or XML API there is logged as an error instead of a critical
  "Unable to reach host", and on firmware 5.1.x `ping()` logs at debug level instead of a warning at every call.
- The device classes' constructors take `keep_alive`, `netio_manager`, `use_https` and `port` by keyword only, which
  breaks code that built a device object itself and not through `init_device()`.
- `rules.delete()`, `pabs.delete()`, `watchdogs.delete()`, and on firmware 5.1.0 and newer `schedules.delete()` and
  `schedules.delete_by_id()`, return once the device no longer lists the element, two seconds after its answer at the
  earliest, and raise `CommunicationError` when it still lists it after 5 s. The device answers a delete before it
  removes the element, so a read right after one could still find it, and the firmware doesn't handle a read while it
  removes the element.

### Deprecated

- Passing a flag by position is deprecated and stops working in PyNetioConf 1.0. Such a call still works and raises a
  `DeprecationWarning`; pass the arguments by keyword. It applies to `keep_alive` and `use_https` of `init_device()`,
  `logout` of `login()`, and everything after the leading arguments of:
  - `rules.set()`, `pabs.set()` and `watchdogs.set()`, after `name`;
  - `outputs.set_schedule()`, `outputs.set_schedule_by_name()` and the same two of `outputs.groups`, after the
    schedule;
  - `protocols.json.set_state()`, `protocols.xml.set_state()` and `protocols.urlapi.set_state()`, after
    `protocol_enabled`;
  - `protocols.telnet.set_state()` and `protocols.modbus.set_state()`, after `port`;
  - `system.set_settings()`, after `port`;
  - every argument of `nbus.set_settings()`, `system.set_periodic_restart()`, `system.set_datetime()`,
    `network.set_server_settings()` and `firmware.update_online()`.

  The flat methods of the same names follow.
- `rules.create()`, `pabs.create()` and `watchdogs.create()` take `(name, config, *, enable)`. The old order
  `(enable, name, config)` still works with the same warning until 1.0.

### Fixed

- `device.version` holds the firmware version on devices with firmware 2.x to 5.0.x as well, such as `(4, 0, 5)`. It
  was `(0, 0, 0)` there.
- On firmware 2.x to 5.0.x a request sent on an expired session, such as the first one after the device restarted, is
  answered after the new login. It raised `KeyError`, or passed the device's error off as an answer; an error in the
  repeated request's answer raises `CommunicationError` now.
- On firmware 2.x to 5.0.x `logout()` sends nothing without a session. It logged in again, and the program's end did so
  for every device object it had logged out, which left sessions open on the device.
- On firmware 2.x to 5.0.x `schedules.delete()` and `schedules.delete_by_id()` raise `CommunicationError` when the
  delete fails. They returned as if it had succeeded, which breaks code that relied on that.
- HTTPS connections offer `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` by default; it was missing from the default cipher
  suites.
- `ssl_context=None` uses the TLS settings built from the other `ssl_*` arguments, as when it isn't given.
- The waits for the restart after `set_server_settings()` and `import_config()` grow on Wi-Fi, over HTTPS and with a
  slow device, as the pauses between requests do.
- `update_firmware()` waits until the device has restarted, up to 180 s after the upload, instead of a fixed 20 to
  100 s, and raises `CommunicationError` when it doesn't. It logs the firmware before and after, with a warning when
  they are the same.
- On firmware 5.0.x and 5.1.x an upload the device answers with an HTTP error raises `CommunicationError` with the
  status and the answer. `update_firmware()` returned the device on its old firmware when the device refused the
  package, and `import_config()` waited for a restart after a refused import.
- `import_config()` follows a configuration that switches the web server between HTTP and HTTPS: it logs in over the
  new scheme, where it failed or left the device object on the old one.
- `get_firmware_updates_list()`, `is_update_available()` and `update_firmware_online()` name an offer the device
  lists without its version or other fields, such as "lists Firmware 5.3.3 without version, releaseNoteEn". They
  said the device got no answer from the update server.
- On firmware 5.1.x, which takes uploads over HTTP only, `import_config()` and `update_firmware()` raise
  `FeatureNotSupported` over HTTPS before anything is sent. The import waited 90 s for a restart that didn't come, and
  the update failed with "Cannot connect to device".
- `get_outputs_data()` works on firmware 5.4.x, which answers with a plain list of the outputs; it raised `TypeError`.
  It raises `CommunicationError` when the reply lacks an output of `get_outputs_list()`, an NBUS client's too.
- Connecting to a 5.x device whose WebSocket connection fails on every attempt keeps the last attempt's error as the
  cause, such as a refused connection or a failed TLS handshake. It was an `UnboundLocalError` about `ws`.
- `get_rules()`, `get_pabs()`, `get_watchdogs()`, `get_schedules()`, their enabled and disabled lists,
  `get_schedule_id()`, `get_schedule_names()` and `delete_schedule()` raise `KeyError` on a reply without its items,
  names or ids instead of returning an empty list or nothing.
- Requests on one 5.x device from several threads no longer mix their replies: a request, a login and a whole file
  upload each have the connection to themselves. The keep-alive thread could read the reply of a request in flight,
  or send its ping between two chunks of an upload; it now skips a ping while the device is in a request.
- A reply to another request, such as a late one, is passed over while a request waits for its own. A later request's
  reply arriving first raised `CommunicationError("Failed to send request")`, or was returned as the reply.
- A request waits for its reply for the connection's timeout in all. Events arriving meanwhile each started the wait
  again.
- `get_active_schedules()` returns the schedules with an interval that covers the device's local time on firmware 5.1.0
  and newer, from each schedule's intervals and the device's clock. It always returned an empty list there.
- `get_input_data()` raises `InvalidSocketIndex` for input numbers below 1. It returned the last input for 0 and
  negative numbers.
- `update_firmware()` works on firmware 5.1.x. It used the deprecated `/api` and failed before uploading.
- A second `update_firmware()` or online update through the same device object no longer raises `CommunicationError`
  ("Device could not be reinstated after update") after the device has updated.
- `get_firmware_updates_list()`, `is_update_available()` and `update_firmware_online()` no longer raise
  `KeyError: 'items'` on firmware 5.1.x.
- `export_config()` returns a dict on firmware 5.1.x instead of a JSON string, and `save_file` no longer encodes it
  twice. This breaks code that parses the returned string.
- `import_config()` waits for the restart after the import and logs in again. On 5.1.x it raised `ReadTimeout` after
  600 s, on 5.2.x and newer it could raise `WebSocketTimeoutException` or return before the restart. The `sleep_time`
  keyword is used only on firmware 2.x to 4.x and the 5.0.x beta now.
- Uploads on 5.2.x and newer (firmware, configuration import, keys and certificates) raise `CommunicationError` naming
  the chunk when the device refuses or doesn't answer it. A refused chunk passed silently, and a missing reply raised a
  bare WebSocket error. `update_firmware()` no longer ignores a failed upload.
- Text outside ASCII is sent as UTF-8 everywhere. The configs of rules, PABs, watchdogs and MQTT-flex, the
  configuration import on 5.1.x and the JSON API of firmware 2.x to 4.x and the 5.0.x beta sent it as `\u` escapes,
  which the firmware cuts off, and doesn't handle when about 150 more characters follow.
- `export_config(save_file)` writes the file as UTF-8. Where the system's default encoding is another, it raised
  `UnicodeEncodeError` for text outside that encoding.
- `set_netio_push_api_state()` raises `InvalidParameterValueError` for a `push_protocol` that isn't a string, as
  documented, instead of `AttributeError`.
- The warning of `set_wifi_static_address(hostname=...)` and the documentation of `hostname` and `rename_device()`
  said that the hostname follows the device name on every 5.x firmware. It does from 5.4.0; firmware 5.x has no
  setting for it.

## [0.3.1] - 2026-10-15

### Added

- Support for firmware 5.4.x: devices running 5.4.0 and newer are created as the new `ESP540Device` class. On 5.4.x
  the library sends `GET` requests where older 5.x firmware uses `SUBSCRIBE`.
- 5.x devices record their firmware version in `version` as `(major, minor, patch)`.
- Python 3.15 support, including the 3.15 classifier and the release workflow's import test.
- `set_user_privileges(username, privileges)` replaces the privileges of an existing user on 5.x firmware. On
  2.x.x-4.x.x devices and the 5.0.x beta it raises `NotImplementedError`.
- `set_user_privilege(username, privilege, state)` grants or takes away one privilege of an existing user on 5.x
  firmware and leaves the others as they are. On 2.x.x-4.x.x devices and the 5.0.x beta it raises
  `NotImplementedError`.
- `constants.USER_PRIVILEGES` lists the privileges a user can have on 5.x firmware.
- `load_defaults()` resets a 5.x device to its factory default configuration, waits until it has restarted and logs in
  again as admin with the default password admin, which the device object uses from then on. The device restarts twice,
  the second time when it marks itself installed; `load_defaults()` returns after both, about a minute after the
  request. The network settings are reset too, so a device with a static IP address can come back at another address.
  The device runs HTTP on port 80 again, and a device object connected over HTTPS switches to HTTP.
  Checked on 5.4.0. On 2.x.x-4.x.x devices and the 5.0.x beta it raises `NotImplementedError`. The timing is set by
  `LOAD_DEFAULTS_GRACE_PERIOD`, `LOAD_DEFAULTS_RETRY_INTERVAL`, `LOAD_DEFAULTS_SETTLE_UPTIME` and
  `LOAD_DEFAULTS_TIMEOUT`, and the default credentials are `DEFAULT_USERNAME` and `DEFAULT_PASSWORD` in `constants`.
- `set_output_action(output_id, action)` controls an output with an `OutputAction` from `constants`: `ON`, `OFF`,
  `SHORT_ON`, `SHORT_OFF` or `TOGGLE`. The short actions switch the output for its reset delay and then back.
  `short_on_output(output_id)` and `toggle_output(output_id)` do one action each, like `set_output` and
  `reset_output`, which now go through `set_output_action` as well. On 2.x.x-4.x.x devices and the 5.0.x beta,
  `set_output_action` does `ON`, `OFF` and `SHORT_OFF` with the requests `set_output` and `reset_output` already used,
  and raises `NotImplementedError` for the others, like `short_on_output` and `toggle_output` do there.
- `set_output_reset_delay(output_id, reset_delay)` sets an output's reset delay in milliseconds on 5.x firmware. On
  2.x.x-4.x.x devices and the 5.0.x beta it raises `NotImplementedError`.
- Enums in `constants` for the settings that take one of a few strings: `NetworkMode` for `set_ethernet_settings`,
  `PushProtocol` for `set_netio_push_api_state`, and `SnmpSecurityLevel`, `SnmpAuthProtocol` and `SnmpPrivProtocol`
  for `set_snmp_v3_api_state`. They are `StrEnum`s, so the plain strings keep working.
- `get_xml_api_state`, `get_urlapi_state`, `create_rule`, `delete_rule_by_name`, `create_pab` and `create_watchdog`,
  which 5.x devices already had, are part of `NETIODevice` now, so they show up for any device `init_device` returns.
  On 2.x.x-4.x.x devices and the 5.0.x beta they raise `NotImplementedError`.
- `update_firmware_online(include_low_level_system=False, version=None)` updates a 5.x device to firmware the NETIO
  update server offers, the newest by default, like "Update device firmware" and "Update incl. low-level system" in the
  web interface. The device downloads the firmware itself; the method waits until it runs the new version and returns
  the device object for it, or this object when no newer firmware is offered. Only firmware the server offers is
  installed: a `version` it doesn't offer raises `ElementNotFound` before anything is sent. A failed download restarts
  the device too; when it doesn't start another attempt within a minute of coming back, the method raises
  `CommunicationError`. The timing is set by `ONLINE_UPDATE_START_TIMEOUT`, `ONLINE_UPDATE_TIMEOUT`,
  `ONLINE_UPDATE_INTERVAL`, `ONLINE_UPDATE_ATTEMPTS`, `ONLINE_UPDATE_RETRY_WAIT` and `ONLINE_UPDATE_RETRY_INTERVAL` in
  `constants`. `update_firmware_incl_low_level_online(version=None)` is a shortcut for it with
  `include_low_level_system=True`, and `is_update_available()` returns whether the server offers newer firmware, so
  `if device.is_update_available(): device = device.update_firmware_online()` updates a device when there is something
  to update to. `get_firmware_updates_list()`, and through it the other two, reuses an answer younger than
  `FIRMWARE_LIST_CACHE_TIME` (120 seconds) instead of checking again, so that runs one check. On 2.x.x-4.x.x devices and
  the 5.0.x beta all three raise `FeatureNotSupported`.

### Changed

- `ws_api.login` raises `CommunicationError` when the connection fails during authentication, instead of passing on
  the WebSocket or socket exception.
- 5.x devices log to the logger of their module, such as `PyNetioConf.ESPCore.esp_540_device`, instead of a logger
  named after the class, such as `ESP540Device`. Configuring the `PyNetioConf` logger now also covers them; code that
  configured the class-named loggers has to switch to the module names.
- The parameters of `ws_api.send_request` are renamed from `type`, `topic` and `data` to `ws_type`, `ws_topic` and
  `ws_data`. Code that calls it with keyword arguments has to be updated.
- Creating a 5.x device no longer sends an extra HELO request when `NetioManager` already passed the HELO reply in.
- Documented every `__init__` parameter and keyword argument of the 5.x device classes, corrected the firmware
  versions in their class docstrings, and corrected the keep-alive interval in `NetioManager.init_device` to 120
  seconds.
- On 5.x firmware, `create_user` raises `InvalidParameterValueError` for privileges the device doesn't know, which it
  used to drop without a word, and `ElementAlreadyExists` for a username that is taken, where the device used to
  keep the existing user unchanged and report success. `remove_user` raises `ElementNotFound` for a user that doesn't
  exist. Code that relied on these calls passing has to handle the exceptions.
- On 5.x firmware, `create_user` and `remove_user` return once `get_users()` shows the change, which the device can
  take a moment to do. They check every 0.5 seconds for up to 3 seconds (`USER_LIST_SYNC_INTERVAL`,
  `USER_LIST_SYNC_TIMEOUT`) and then raise `CommunicationError`. The user management methods also send one more
  `users/list` request to check that the user exists.
- On 2.x.x-4.x.x devices and the 5.0.x beta, `get_users` returns a dictionary keyed by username, as documented and as
  on 5.x firmware, instead of the device's list of users. Code that iterated the list has to iterate `.values()`.
- On 5.x firmware, `set_ethernet_settings` and `set_snmp_v3_api_state` raise `InvalidParameterValueError` for a
  `network_mode`, `security_level`, `auth_protocol` or `priv_protocol` the device doesn't know, before sending
  anything, instead of sending it to the device. `set_netio_push_api_state` already did that for `push_protocol`.
- Modules no longer import names they don't use, so those names can't be imported from them any more. For example
  `from PyNetioConf.NetioManager import FirmwareVersionNotSupported` now fails; import exceptions from
  `PyNetioConf.exceptions`, constants from `PyNetioConf.constants`, and the device classes from their own modules.
  `PyNetioConf` declares `__all__ = ["NetioManager"]`, so `from PyNetioConf import *` imports only `NetioManager`.
- When a 5.x connection attempt fails, the debug log says why.
- On 5.x firmware, `netio_push_api_push_now` raises `FeatureNotSupported` instead of `NotImplementedError`. 5.x
  firmware has no supported way to push on demand; it pushes on its period and when the current changes. Code that
  catches `NotImplementedError` around the call has to catch `FeatureNotSupported`.
- On 2.x.x-4.x.x devices and the 5.0.x beta, `get_firmware_updates_list` raises `FeatureNotSupported` instead of
  `NotImplementedError`. That firmware can't check for updates itself; NETIO Cloud starts its online updates. Code that
  catches `NotImplementedError` around the call has to catch `FeatureNotSupported`.
- On 5.x firmware, `get_firmware_updates_list()` returns an empty list when there is no newer firmware. It used to
  return the device's item named "No new firmware available", with an empty version and empty download links. Code that
  looks for that item has to check for an empty list.
- On 5.2.x and newer, `upload_mqtt_client_key`, `upload_mqtt_client_certificate` and `upload_mqtt_ca_certificate` send
  the file in chunks of 2048 bytes, like the web interface, instead of the whole file in one message.
- On 5.x firmware, `set_server_settings` waits until the device is back after the change, which restarts it, and logs
  in again, 15 to 25 seconds after the request (`WEB_SERVER_RESTART_TIMEOUT`, `WEB_SERVER_RESTART_INTERVAL`). It used
  to return at once. Settings the device already has aren't sent, since any change restarts the device. The device
  runs either HTTP or HTTPS, so `http_enable` and `https_enable` both `True` or both `False` raise
  `InvalidParameterValueError`, where the device used to pick one. A change that would leave the device's server on
  another port than the one the device object connects on raises `NotImplementedError` before anything is sent. A
  refused change raises `PermissionError` or `CommunicationError`. Code that called it with both servers enabled, or
  that moved the server to another port, has to be changed.

### Deprecated

- `get_measurement()` on 5.x devices. It warns with `DeprecationWarning`, returns what `get_outputs_data()` returns
  and will be removed in 1.0. It used to return the device's whole reply to `outputs/measure`, so code that read
  `type`, `status` or `data` from it breaks; use `get_outputs_data()`.

### Removed

- Support for Python 3.10, which reached its end of life in October 2026. PyNetioConf now needs Python 3.11 or newer.
  On Python 3.10, pip and uv keep installing 0.3.0b1.

### Fixed

- `update_firmware` takes the path of the firmware file on every firmware version, as it already did on 5.2.x and
  newer. On 2.x.x-4.x.x devices, the 5.0.x beta and 5.1.x only a file opened in binary mode worked, although 5.1.x
  declared a path. `NETIODevice.update_firmware` documents the parameter and that it returns the device object for
  the new firmware.
- `import_config` takes the path of the configuration file on every firmware version, as it already did on 5.2.x and
  newer. On 2.x.x-4.x.x devices, the 5.0.x beta and 5.1.x only an open file worked. `NETIODevice.import_config`
  documents the paths and files it takes.
- `update_firmware` on 2.x.x-4.x.x devices raises `CommunicationError` when the device has no `NetioManager` to create
  the updated device object, instead of `AttributeError`, as on 5.x.
- Certificate and key uploads (`esp_api.send_file`, used for the MQTT and HTTPS certificates) no longer fail with
  `UnboundLocalError` when they retry an HTTPS server key or certificate after a failed attempt. An upload path of a
  kind the library doesn't know raises `CommunicationError` instead of `UnboundLocalError`.
- `create_rule`, `create_pab`, `create_watchdog` and `create_schedule` raise `ElementAlreadyExists` when the name is
  taken, instead of `RuntimeError: No active exception to reraise`.
- `examples/usage_example.py` calls `get_output_states()`, the `get_socket_states()` it called no longer exists.
- Ctrl-C stops the program while `init_device` detects the firmware version and during `esp_api.check_connectivity`.
  Both caught every exception, `KeyboardInterrupt` included; now `check_connectivity` catches only request errors and
  the version detection only `Exception`.
- Firmware updates on 2.x.x-4.x.x devices and the 5.0.x beta no longer fail with `AttributeError` after the upload,
  the device now keeps the `NetioManager` it was created by.
- `NetioManager.update_device` now updates the device it was given; it used to match devices by serial number, which
  is empty for all devices, so with several devices it reconnected to the first one in the list.
- Firmware updates on 5.1.x and newer now also work when the device was created by a subclass of `NetioManager`.
- `system_reset` restarted the device again after each reconnect: it re-sent the request after the device dropped the
  connection to restart. A `ConnectionResetError` now also triggers a reconnect.
- On 5.x firmware, `change_password` and `change_user_password` hashed the new password with an empty public key,
  which could lock the account out. On 5.2.x–5.3.x they failed with `AttributeError` instead. Both now use the
  device's current public key.
- Over HTTPS, reconnects, for example after a device restart, used no SSL options, so they could be rejected by the
  device's self-signed certificate. They now use the same options as the first connection. Creating a device with
  `use_https=True` without an already-authenticated connection no longer fails with `AttributeError`.
- On 5.x firmware, `update_firmware` no longer fails with `AttributeError` when the device was created with
  `keep_alive=False`.
- On 5.x firmware, `user_permissions` is now filled with the privileges of the logged-in user; it used to be always
  empty, so `update_firmware` on 5.1.x always failed with `PermissionError`. Creating a 5.x device sends one more
  request to read the privileges.
- `update_firmware` and `import_config` on 2.x.x-4.x.x, the 5.0.x beta and 5.1.x accept in-memory files such as
  `io.BytesIO`; they used to fail with `AttributeError` when logging the file name.
- On 5.1.x firmware, `import_config` failed with `AttributeError` when logging back in after the device restarted. It
  now reconnects with `login`.
- On 5.2.x and newer, `update_firmware` and `import_config` accept a file path (`str` or `os.PathLike`).
  `update_firmware` used to skip the upload for a path and continue as if the update had happened, and
  `import_config` ignored `Path` objects and missing files. `import_config` also accepts files opened in text mode,
  like on older firmware. Unsupported file types now raise `TypeError` and missing files `FileNotFoundError`, before
  anything is sent to the device.
- On 5.x firmware, logging in to a device that can't be reached kept calling itself until it failed with
  `RecursionError`, which took minutes. `login` now makes up to 3 attempts, each connecting if needed and sending
  HELO and AUTH, so a connection that drops during login is also retried, and then raises `CommunicationError`.
- `ws_api.send_request` reconnected without a limit when the connection kept dropping. It now keeps reconnecting for
  up to 60 seconds (`WS_RECONNECT_TIMEOUT`), starting a reconnect at most every 10 seconds (`WS_RECONNECT_INTERVAL`),
  and then raises `CommunicationError`.
- On 5.x firmware, a wrong username or password went unnoticed: creating the device failed later with a `KeyError`,
  and `login` reported success. A refused login now raises `AuthError` with the error code the device sent, such as
  `InvalidCredentials`, or `TooManyFailLogin` while the device refuses logins after repeated failures. `login` doesn't
  retry it, since every attempt counts towards that lockout. Code that caught `KeyError` for wrong credentials has to
  catch `AuthError`.
- On 5.x firmware, `get_user_privileges` and `change_user_password` for a user that doesn't exist raise
  `ElementNotFound`. They used to request that user's config and failed after a minute with `CommunicationError`.
- On 5.x firmware, `change_password`, and `change_user_password` for the logged-in user, also change the password the
  device object logs in with, so logging in again after a dropped connection no longer fails with `AuthError`.
- Corrected the docstrings of the user management methods: the privileges `create_user` accepts, what `get_users`
  returns, which privilege changing a password needs, and that 5.x firmware doesn't use `old_password`.
- On 2.x.x-4.x.x devices and the 5.0.x beta, `change_password` passed its arguments to `change_user_password` in the
  wrong order, so it sent the new password as the username and the current password as the new one.
- On 2.x.x-4.x.x devices and the 5.0.x beta, `change_user_password` no longer writes the new password into its debug
  log message.
- `login` with other credentials than the device object had kept the old `username`, `password` and
  `user_permissions`. `change_password` then changed the previous user's password, and the logins after a dropped
  connection went back to the previous user. `login` now keeps the credentials of a successful login and, when the
  user changes, reads the new user's privileges into `user_permissions`.
- On 5.x firmware, `reset_output` resets the output: it switches it off for its reset delay and then on again. It used to
  raise `NotImplementedError`.
- On 5.x firmware, `logout` now closes the WebSocket connection and stops the keep-alive. It used to only drop the
  connection, so the device kept the session open until Python's garbage collector closed the socket, and on 5.2.x and
  newer the keep-alive logged in again on a new connection within 120 seconds. The device has room for only a few
  sessions. The connections left behind by failed login attempts, reconnects, device objects that failed to initialize
  and the exit of the program are closed as well.
- On 5.x firmware, `get_output_state(output_id)` raises `InvalidSocketIndex` for an output the device doesn't have. It
  took the output at that position in the list without checking the id, so 0 returned the state of the last output and
  an id above the number of outputs raised `IndexError`. Code that caught `IndexError` has to catch
  `InvalidSocketIndex`.
- On 5.x firmware, `get_firmware_updates_list()` waits until the device has the update server's answer, which takes a
  few seconds, and raises `CommunicationError` when the device gets none (`FIRMWARE_LIST_TIMEOUT`, 60 seconds). It used
  to read the list right after asking for the check, so it returned the answer of the previous check, or an item with
  empty fields when the device hadn't checked since it started.
- On 5.2.x and newer, `upload_https_private_key` and `upload_https_certificate` failed with `KeyError: 'uploadPath'`
  before uploading anything. Since 5.2.0 the device takes these files over the WebSocket in chunks, like the firmware
  update and the configuration import, and the methods now upload them that way.
- On 5.x firmware, after `set_server_settings` switched the device between HTTP and HTTPS, the device object went on
  connecting the old way and failed with `CommunicationError` after a minute. It now switches `use_https` with the
  device. Device objects created over HTTP get the same SSL options as ones created over HTTPS, so they can connect
  over HTTPS after the switch.

## [0.3.0b1] - 2026-10-05

First public release, published to PyPI as a beta.

[Unreleased]: https://github.com/netioproducts/PyNetioConf/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/netioproducts/PyNetioConf/compare/v0.3.0b1...v0.3.1
[0.3.0b1]: https://github.com/netioproducts/PyNetioConf/releases/tag/v0.3.0b1
