"""Coordinator transport to the controller: pinned DDS checks and one in-flight request."""
from __future__ import annotations

from array import array
import os

from .common import digest, write_new
from .network import physical_network


def physical_transport(manifest):
    if os.environ.get('ROS_DISTRO') != 'jazzy' or os.environ.get('RMW_IMPLEMENTATION') != 'rmw_fastrtps_cpp':
        raise ValueError('Pinned Jazzy/Fast DDS runtime required')
    if os.environ.get('FASTDDS_BUILTIN_TRANSPORTS') != 'UDPv4':
        raise ValueError('Explicit UDPv4 transport required')
    profile = os.environ.get('FASTRTPS_DEFAULT_PROFILES_FILE')
    if not profile:
        raise ValueError('Pinned physical-Ethernet-only Jetson DDS profile required')
    return physical_network(manifest, 'jetson', profile)


class ByteTransport:
    """One in-flight request, with no new call after unconsumed uncertainty.

    Only an EXECUTE makes the transport pending: a HELLO dispatches no work, so a
    failed HELLO is an ordinary error. ``defer_to_ta`` (the lease coordinator,
    change request E6-3): the pending mark lasts only for the call itself. An
    unknown or unconsumed EXECUTE outcome is then held by the TA's own state
    (PENDING; ``must_new_boot`` after the abort) and by the controller's per-process
    ``boot_id``, which, unlike this flag, survive a coordinator restart.
    """
    def __init__(self, client, node, request_factory, rclpy, protocol, event, *, defer_to_ta=False):
        self.client, self.node, self.factory = client, node, request_factory
        self.rclpy, self.protocol, self.event = rclpy, protocol, event
        self.pending = False
        self.defer_to_ta = defer_to_ta

    def call(self, request_raw, request_path, response_path):
        if self.pending:
            raise RuntimeError('UNKNOWN pending operation: automatic progression blocked')
        if len(request_raw) > 65664:
            raise ValueError('Request exceeds supported framing')
        kind = self.protocol.strict_decode(request_raw, 65664)['type']
        if kind not in ('HELLO', 'EXECUTE'):
            raise ValueError('Unsupported controller request')
        write_new(request_path, request_raw)
        self.pending = kind == 'EXECUTE'
        self.event('POSSIBLE_DISPATCH', request_sha256=digest(request_raw))
        try:
            request = self.factory()
            request.request = array('B', request_raw)
            future = self.client.call_async(request)
            self.rclpy.spin_until_future_complete(self.node, future, timeout_sec=180)
            if not future.done() or future.result() is None:
                raise RuntimeError('Response missing')
            raw = bytes(future.result().response)
            write_new(response_path, raw)
            if len(raw) > 262272:
                raise ValueError('Unsupported response size; no truncation')
            response = self.protocol.strict_decode(raw, 262272)
            if kind == 'HELLO' and response.get('type') == 'HELLO':
                self.pending = False
            elif kind != 'EXECUTE' or response.get('type') != 'EVIDENCE':
                raise ValueError('Unsigned rejection/unavailability or unexpected response is diagnostic')
            return response
        except BaseException as error:
            if kind == 'HELLO':
                raise RuntimeError('HELLO failed; no work was dispatched') from error
            raise RuntimeError('UNKNOWN after possible dispatch; no retry or progression') from error
        finally:
            if self.defer_to_ta:
                self.pending = False

    def consume_authenticated_evidence(self):
        if not self.pending:
            raise RuntimeError('No pending evidence to consume')
        self.pending = False
