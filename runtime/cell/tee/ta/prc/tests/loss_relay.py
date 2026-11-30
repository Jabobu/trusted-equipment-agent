"""Lab-only ROS relay for a real response-loss experiment.

It forwards the exact PRC byte service to the real controller. It retains one
EXECUTE/EVIDENCE response and deliberately never returns that response to its
caller. It cannot sign, invoke the TA, retrieve reports or authorize motion.
Only a separately coordinated final loss experiment should launch this service.
"""
from __future__ import annotations

import argparse
from array import array
from hashlib import sha256
import json
import os
from pathlib import Path
import threading
import time

from runtime.prc.common import MANIFEST, modules, pinned_scene, write_new
from runtime.prc.network import physical_network

UPSTREAM = '/prc/controller/exchange'
LAB_SERVICE = '/prc/lab/drop_exchange'
REQUEST_MAX = 65664
RESPONSE_MAX = 1048704
UPSTREAM_TIMEOUT_SECONDS = 170
WITHHOLD_SECONDS = 240  # exceeds the bridge's 180 s response timeout


class Withheld(RuntimeError):
    """Intentional local termination of the callback without a ROS response."""


def no_response():
    # A finite wait permits the lab process to exit without a stuck worker.
    # Even after the wait, raising prevents a late reply from being emitted.
    threading.Event().wait(WITHHOLD_SECONDS)
    raise Withheld('Intentionally withheld original controller response')


class LossRelay:
    """Single-flight opaque relay with a fail-closed final EXECUTE latch."""
    def __init__(self, forward, protocol, evidence, withhold=no_response):
        self.forward, self.protocol, self.evidence, self.withhold = forward, protocol, Path(evidence), withhold
        self.evidence.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.lock = threading.Lock()
        self.blocked = False
        self.count = 0
        self.forwarded = 0
        self.responses = 0
        self.withheld = 0
        self.busy = protocol.encode({'version': 1, 'type': 'REJECTED', 'reason': 'BUSY'})

    def _event(self, path, **fields):
        fields['monotonic_ns'] = time.monotonic_ns()
        write_new(path, (json.dumps(fields, indent=2, sort_keys=True) + '\n').encode())

    def handle(self, raw):
        if type(raw) is not bytes or not 0 < len(raw) <= REQUEST_MAX:
            raise ValueError('Invalid bounded relay request')
        if not self.lock.acquire(blocking=False):
            return self.busy
        try:
            if self.blocked:
                return self.busy
            self.count += 1
            stem = self.evidence / f'{self.count:06d}'
            request = self.protocol.strict_decode(raw, REQUEST_MAX)
            if type(request) is not dict or request.get('type') not in ('HELLO','EXECUTE'):
                raise ValueError('Only original HELLO and EXECUTE requests are accepted')
            kind = request['type']
            write_new(stem.with_suffix('.request.cbor'), raw)
            self._event(stem.with_suffix('.forward-start.json'), kind=kind, request_sha256=sha256(raw).hexdigest())
            # No later request may reach the controller after any EXECUTE,
            # including if evidence persistence fails after the call.
            if kind == 'EXECUTE':
                self.blocked = True
            try:
                self.forwarded += 1
                response = self.forward(raw)
                if type(response) is not bytes or not 0 < len(response) <= RESPONSE_MAX:
                    raise ValueError('Invalid bounded upstream response')
                write_new(stem.with_suffix('.response.cbor'), response)
                self.responses += 1
                decoded = self.protocol.strict_decode(response, RESPONSE_MAX)
                if type(decoded) is not dict:
                    raise ValueError('Malformed upstream response')
            except BaseException as error:
                # The upstream may already have executed, regardless of this
                # exception. Prevent all subsequent forwarding from this relay.
                self.blocked = True
                self._event(stem.with_suffix('.upstream-unknown.json'), kind=kind,
                            error_type=type(error).__name__, diagnostic=str(error))
                raise
            self._event(stem.with_suffix('.response-retained.json'), kind=kind,
                        request_sha256=sha256(raw).hexdigest(), response_sha256=sha256(response).hexdigest(),
                        response_type=decoded.get('type'))
            if kind == 'EXECUTE':
                if (decoded.get('type') == 'EVIDENCE' and type(decoded.get('evidence')) is bytes
                        and decoded['evidence']):
                    # Record the exact report separately, but never expose it via
                    # a retrieval API or send the response back to the caller.
                    write_new(stem.with_suffix('.report.cbor'), decoded['evidence'])
                    self.withheld += 1
                    self._event(stem.with_suffix('.withheld.json'), request_sha256=sha256(raw).hexdigest(),
                                response_sha256=sha256(response).hexdigest(),
                                report_sha256=sha256(decoded['evidence']).hexdigest(),
                                hold_seconds=WITHHOLD_SECONDS, accepted_count=self.count,
                                forwarded_count=self.forwarded, response_count=self.responses,
                                withheld_count=self.withheld)
                    self.withhold()
                    raise Withheld('Withhold callback returned unexpectedly')
            return response
        finally:
            self.lock.release()


def physical_transport(manifest):
    if os.environ.get('ROS_DISTRO') != 'jazzy' or os.environ.get('RMW_IMPLEMENTATION') != 'rmw_fastrtps_cpp':
        raise ValueError('Pinned Jazzy/Fast DDS runtime required')
    if os.environ.get('FASTDDS_BUILTIN_TRANSPORTS') != 'UDPv4':
        raise ValueError('Explicit UDPv4 transport required')
    profile = os.environ.get('FASTRTPS_DEFAULT_PROFILES_FILE')
    if not profile:
        raise ValueError('Pinned workstation physical-Ethernet DDS profile required')
    return physical_network(manifest, 'workstation', profile)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scene', required=True)
    parser.add_argument('--evidence', required=True, help='New local directory; never a retrieval endpoint')
    parser.add_argument('--manifest', default=str(MANIFEST))
    args = parser.parse_args()
    pinned_scene(args.scene, args.manifest)
    protocol, _, _, _, _, _ = modules()
    physical_transport(args.manifest)
    import rclpy
    from rclpy.callback_groups import ReentrantCallbackGroup
    from rclpy.executors import MultiThreadedExecutor
    from rclpy.qos import qos_profile_services_default
    from prc_interfaces.srv import Exchange
    if rclpy.get_rmw_implementation_identifier() != 'rmw_fastrtps_cpp':
        raise ValueError('Unexpected active RMW')
    rclpy.init(args=[])
    node = rclpy.create_node('prc_lab_response_loss_relay')
    group = ReentrantCallbackGroup()
    client = node.create_client(Exchange, UPSTREAM, qos_profile=qos_profile_services_default,
                                callback_group=group)
    if not client.wait_for_service(timeout_sec=15):
        raise RuntimeError('Controller service unavailable before relay startup')

    def forward(raw):
        request = Exchange.Request()
        request.request = array('B', raw)
        future = client.call_async(request)
        done = threading.Event()
        future.add_done_callback(lambda _: done.set())
        if not done.wait(UPSTREAM_TIMEOUT_SECONDS):
            raise TimeoutError('Upstream response unavailable; execution may have occurred')
        response = future.result()
        if response is None:
            raise RuntimeError('Upstream response unavailable; execution may have occurred')
        return bytes(response.response)

    relay = LossRelay(forward, protocol, args.evidence)
    def callback(request, response):
        if len(request.request) > REQUEST_MAX:
            raise ValueError('Oversized ROS request')
        response.response = array('B', relay.handle(bytes(request.request)))
        return response
    service = node.create_service(Exchange, LAB_SERVICE, callback,
                                  qos_profile=qos_profile_services_default, callback_group=group)
    executor = MultiThreadedExecutor(num_threads=3)
    executor.add_node(node)
    try:
        print('PRC_LAB_LOSS_RELAY_READY ' + LAB_SERVICE, flush=True)
        executor.spin()
    finally:
        executor.shutdown(timeout_sec=5)
        node.destroy_node()
        rclpy.shutdown()


if __name__ == '__main__':
    main()
