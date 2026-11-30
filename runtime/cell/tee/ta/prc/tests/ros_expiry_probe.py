"""Isolated real-ROS expiry regression using the pinned scene's synthetic unit rig.

No TA, robot, Isaac physics, persistent signing key, or remote network is used.
"""
from __future__ import annotations

import argparse
from array import array
from concurrent.futures import Future
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from threading import Thread
import time

from runtime.prc.common import MANIFEST, pinned_scene, write_new


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scene', required=True)
    parser.add_argument('--evidence', required=True)
    parser.add_argument('--manifest', default=str(MANIFEST))
    args = parser.parse_args()
    if os.environ.get('ROS_DOMAIN_ID') != '94':
        raise ValueError('Use isolated test domain 94')
    if os.environ.get('ROS_DISTRO') != 'jazzy' or os.environ.get('RMW_IMPLEMENTATION') != 'rmw_fastrtps_cpp':
        raise ValueError('Pinned Jazzy/Fast DDS required')
    if os.environ.get('FASTDDS_BUILTIN_TRANSPORTS') != 'UDPv4':
        raise ValueError('UDPv4 required')
    root, pin = pinned_scene(args.scene, args.manifest)
    # Existing test rig provides ephemeral keys, a controllable clock and a
    # scripted synthetic backend. Its imports were verified by pinned_scene.
    sys.path.insert(0, str(root / 'tests/acceptance'))
    from test_controller import Rig, INITIAL
    from tools.controller_fixture import authenticated_evidence, command_for
    from tools.ros2_endpoint import MainThreadExchange, make_service, SERVICE_NAME
    from protected_robot_controller.interface import ControllerInterface, MAX_RESPONSE_BYTES
    from protected_robot_controller.protocol import encode, strict_decode
    import rclpy
    from rclpy.executors import MultiThreadedExecutor, SingleThreadedExecutor
    from prc_interfaces.srv import Exchange

    if rclpy.get_rmw_implementation_identifier() != 'rmw_fastrtps_cpp':
        raise ValueError('Unexpected active RMW')
    evidence = Path(args.evidence)
    evidence.mkdir(mode=0o700, parents=True, exist_ok=False)
    rig = Rig()
    exchange = MainThreadExchange(ControllerInterface(rig.controller))
    rclpy.init(args=[])
    server = rclpy.create_node('prc_synthetic_expiry_server')
    service = make_service(server, exchange)
    server_executor = MultiThreadedExecutor(num_threads=2)
    server_executor.add_node(server)
    server_thread = Thread(target=server_executor.spin, daemon=True)
    server_thread.start()
    finished = Future()

    def client_work():
        node = rclpy.create_node('prc_synthetic_expiry_client')
        executor = SingleThreadedExecutor()
        executor.add_node(node)
        events = []
        def call(label, message):
            raw = encode(message)
            write_new(evidence / (label + '.request.cbor'), raw)
            request = Exchange.Request()
            request.request = array('B', raw)
            future = peer.call_async(request)
            executor.spin_until_future_complete(future, timeout_sec=15)
            if not future.done() or future.result() is None:
                raise TimeoutError('Missing ROS response')
            response_raw = bytes(future.result().response)
            write_new(evidence / (label + '.response.cbor'), response_raw)
            result = strict_decode(response_raw, MAX_RESPONSE_BYTES)
            events.append({'label': label, 'request_sha256': sha256(raw).hexdigest(),
                           'response_sha256': sha256(response_raw).hexdigest(),
                           'response_type': result.get('type'), 'reason': result.get('reason')})
            return result
        try:
            peer = node.create_client(Exchange, SERVICE_NAME)
            if not peer.wait_for_service(timeout_sec=15):
                raise RuntimeError('Isolated ROS service unavailable')
            hello = call('01-hello', {'version': 1, 'type': 'HELLO'})
            rig.command = command_for(hello, INITIAL, rig.command['trajectory'])
            expired = rig.signed()
            # The controller clock, not the host wall clock, reaches the deadline.
            rig.clock.now = hello['expires_ns']
            response = call('02-expired', {'version': 1, 'type': 'EXECUTE', 'command': expired})
            if response != {'version': 1, 'type': 'REJECTED', 'reason': 'EXPIRED'}:
                raise AssertionError('Expired command did not receive EXPIRED')
            if rig.backend.writes or rig.backend.stops or rig.backend.steps:
                raise AssertionError('Expired command reached the synthetic backend')
            zero = {'drive_writes': len(rig.backend.writes), 'stops': len(rig.backend.stops),
                    'steps': rig.backend.steps}
            hello2 = call('03-fresh-hello', {'version': 1, 'type': 'HELLO'})
            rig.command = command_for(hello2, INITIAL, rig.command['trajectory'])
            fresh = rig.signed()
            response = call('04-fresh-execute', {'version': 1, 'type': 'EXECUTE', 'command': fresh})
            if response.get('type') != 'EVIDENCE':
                raise AssertionError('Fresh positive control was not accepted')
            report = authenticated_evidence(response['evidence'], rig.evidence_key.public_key())
            if report['terminal_state'] != 'COMPLETE' or report['sample_count'] != 23 or not rig.backend.writes:
                raise AssertionError('Fresh positive control did not complete synthetic capture')
            finished.set_result({'status': 'PASS', 'scope': 'actual ROS service; synthetic clock and backend; disposable keys',
                                 'scene_commit': pin['commit'], 'ros_domain_id': 94,
                                 'rmw': rclpy.get_rmw_implementation_identifier(),
                                 'expired_zero_backend': zero, 'fresh_sample_count': report['sample_count'],
                                 'fresh_drive_writes': len(rig.backend.writes), 'events': events})
        except BaseException as error:
            finished.set_exception(error)
        finally:
            executor.shutdown()
            node.destroy_node()

    worker = Thread(target=client_work, daemon=True)
    try:
        worker.start()
        deadline = time.monotonic() + 45
        while not finished.done():
            if time.monotonic() >= deadline:
                raise TimeoutError('Isolated expiry probe did not finish')
            exchange.pump_once(timeout=0.05)
        result = finished.result()
        write_new(evidence / 'result.json', (json.dumps(result, indent=2, sort_keys=True) + '\n').encode())
        print('ROS_EXPIRY_SYNTHETIC_PASS', flush=True)
    finally:
        server_executor.shutdown(timeout_sec=5)
        server_thread.join(timeout=5)
        worker.join(timeout=5)
        server.destroy_node()
        rclpy.shutdown()


if __name__ == '__main__':
    main()
