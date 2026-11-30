"""Explicit trusted physical-Ethernet selection; no automatic interface fallback."""
import fcntl
import ipaddress
import json
from pathlib import Path
import re
import socket
import struct
import xml.etree.ElementTree as ET

from .common import digest

NS = '{http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles}'


def _inspect_interface(name):
    path = Path('/sys/class/net') / name
    device = path / 'device'
    if not device.exists() or (path / 'wireless').exists():
        raise ValueError('Configured interface is not a physical Ethernet device')
    if re.search(r'/usb[0-9]+(?:/|$)', str(device.resolve())):
        raise ValueError('USB interfaces are not permitted for the PRC data link')
    mac = (path / 'address').read_text().strip().lower()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        response = fcntl.ioctl(probe.fileno(), 0x8915, struct.pack('256s', name.encode()))
        ipv4 = socket.inet_ntoa(response[20:24])
        probe.bind((ipv4, 0))
    return mac, ipv4


def _check_profile(data, address):
    root = ET.fromstring(data)
    descriptors = root.findall('.//' + NS + 'transport_descriptor')
    builtin = root.findall('.//' + NS + 'useBuiltinTransports')
    participants = root.findall('.//' + NS + 'userTransports/' + NS + 'transport_id')
    if len(descriptors) != 1 or len(builtin) != 1 or builtin[0].text != 'false' or len(participants) != 1:
        raise ValueError('DDS profile must use exactly one explicit transport')
    descriptor = descriptors[0]
    identity = descriptor.find(NS + 'transport_id')
    kind = descriptor.find(NS + 'type')
    whitelist = descriptor.find(NS + 'interfaceWhiteList')
    if (identity is None or not identity.text or participants[0].text != identity.text
            or kind is None or kind.text != 'UDPv4' or whitelist is None
            or len(whitelist) != 1 or whitelist[0].tag != NS + 'address' or whitelist[0].text != address):
        raise ValueError('DDS profile must whitelist exactly the configured Ethernet IPv4')


def physical_network(manifest, role, profile):
    if role not in ('jetson', 'workstation'):
        raise ValueError('Unsupported physical network role')
    pins = json.loads(Path(manifest).read_bytes())['runtime']
    config = pins.get('physical_ethernet', {}).get(role)
    if type(config) is not dict or set(config) != {'interface', 'mac', 'ipv4'}:
        raise ValueError('Trusted physical Ethernet configuration is required')
    name, mac, address = config['interface'], config['mac'], config['ipv4']
    if (type(name) is not str or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', name)
            or type(mac) is not str or not re.fullmatch(r'[0-9a-f]{2}(?::[0-9a-f]{2}){5}', mac)
            or type(address) is not str):
        raise ValueError('Invalid physical Ethernet configuration')
    ip = ipaddress.IPv4Address(address)
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        raise ValueError('Configured data address is not a unicast Ethernet IPv4')
    data = Path(profile).read_bytes()
    if digest(data) != pins['dds_profile_sha256'][role]:
        raise ValueError('DDS profile differs from trusted manifest')
    _check_profile(data, address)
    actual_mac, actual_ip = _inspect_interface(name)
    if (actual_mac, actual_ip) != (mac, address):
        raise ValueError('Physical Ethernet device identity or IPv4 differs from trusted manifest')
    return dict(config)
