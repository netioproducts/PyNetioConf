"""
Connects a device to AWS IoT Core over MQTT, authenticated by a client certificate.

Needs firmware 5.x. Before running it, disable MQTT on the device: the key and the certificates have to be uploaded
while MQTT is disabled. On firmware older than 5.4.0 the device certificate file has to be at least as long as the CA
file.

Set the constants below, then run it from the PyNetioConf folder with
`uv run examples/connect_to_aws_mqtt_with_cert.py`. The private key and the device certificate come from AWS, for
example in the connect package it offers for a thing; the script downloads Amazon's root CA certificate itself.
"""

import requests

from PyNetioConf import NetioManager

# import json # Only needed if reading MQTT configuration from a file

# The device to connect to AWS IoT Core
DEVICE_IP = "192.168.1.17"
USERNAME = "admin"
PASSWORD = "admin"


nm = NetioManager()
netio_device = nm.init_device(DEVICE_IP, USERNAME, PASSWORD)

# The device connects to AWS with the private key, the device certificate and Amazon's root CA certificate, which are
# uploaded first, as PEM text, with MQTT disabled (see above). The device uses them only with "clientcert": True in the
# MQTT configuration below, and takes them up with the next configuration it gets.

PRIVATE_KEY_PATH = "/path/to/private.key"
DEVICE_CERTIFICATE_PATH = "/path/to/device/cert.pem"
# ROOT_CA_CERTIFICATE_PATH = "/path/to/root/ca.pem" # Root CA can be downloaded directly from Amazon

# The device's private key and certificate from AWS
with open(PRIVATE_KEY_PATH) as private_key:
    key = private_key.read()
    netio_device.protocols.mqtt.upload_client_key(key)

with open(DEVICE_CERTIFICATE_PATH) as device_cert:
    certificate = device_cert.read()
    netio_device.protocols.mqtt.upload_client_certificate(certificate)

# Amazon's root CA certificate, downloaded from Amazon; a downloaded file can be read and uploaded like the ones above
root_ca = requests.get("https://www.amazontrust.com/repository/AmazonRootCA1.pem").text
netio_device.protocols.mqtt.upload_ca_certificate(root_ca)

# The MQTT configuration can come from a file or, as here, from a dict in the script

# MQTT_CONFIG_PATH = "/path/to/config.json"
# device_config = json.load(MQTT_CONFIG_PATH) # Use this if you have a configuration file

# The AWS IoT endpoint of your account
MQTT_BROKER = "mqtt.broker.address.com"

# The client ID and the topics have to be allowed by the AWS IoT policy attached to the device certificate
device_config = {
    "broker": {
        "clientid": "netio${DEVICE_SN}",
        "keepalive": 30,
        "password": "",
        "port": 8883,
        "protocol": "mqtt",
        "ssl": True,
        "type": "generic",
        "url": MQTT_BROKER,
        "username": "",
        "clientcert": True,
    },
    "publish": [
        {
            "events": [{"source": "OUTPUTS/1/STATE", "type": "change"}],
            "payload": "${INOUT_STATUS}",
            "qos": 0,
            "retain": False,
            "topic": "devices/${DEVICE_NAME}/messages/devicebound/",
        }
    ],
    "subscribe": [
        {"action": "${payload}", "qos": 0, "target": "REST_JSON", "topic": "devices/${DEVICE_NAME}/messages/events/"}
    ],
}

# Sets the configuration and enables MQTT; the device then connects to AWS IoT Core
netio_device.protocols.mqtt.set_state(True, device_config)
