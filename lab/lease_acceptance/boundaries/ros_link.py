"""The direct Ethernet cable between the workstation and the Jetson, which
carries ROS 2 (Fast DDS over UDPv4) between the TA's bridge and the controller.

Read-only checks: both interfaces carry the configured IPv4 address, each side
can reach the other over the cable, and the deployed Fast DDS profiles match
the hashes recorded when the link was commissioned.
"""
from __future__ import annotations

import hashlib
import shlex
from pathlib import Path

from . import Check


class RosLink:
    def __init__(self, site, shell, jetson):
        self.site = site
        self.shell = shell
        self.jetson = jetson
        self.ws_iface = site.require('ros_link.workstation_interface')
        self.ws_ip = site.require('ros_link.workstation_ipv4')
        self.jetson_iface = site.require('ros_link.jetson_interface')
        self.jetson_ip = site.require('ros_link.jetson_ipv4')
        self.domain = site.get('ros_link.ros_domain_id')
        self.ws_profile = site.get('ros_link.workstation_dds_profile')
        self.jetson_profile = site.get('ros_link.jetson_dds_profile')
        self.ws_profile_sha = site.get('ros_link.workstation_dds_profile_sha256')
        self.jetson_profile_sha = site.get('ros_link.jetson_dds_profile_sha256')

    def _local_ipv4(self, iface: str) -> list[str]:
        r = self.shell.run(['ip', '-4', '-o', 'addr', 'show', 'dev', iface], timeout=5)
        return [w for line in r.stdout.splitlines() for w in line.split() if '/' in w and w[0].isdigit()]

    def _remote_ipv4(self, iface: str) -> list[str]:
        r = self.jetson.run(f'ip -4 -o addr show dev {shlex.quote(iface)}', timeout=10)
        return [w for line in r.stdout.splitlines() for w in line.split() if '/' in w and w[0].isdigit()]

    def checks(self) -> list[Check]:
        out = []
        ws = self._local_ipv4(self.ws_iface)
        out.append(Check('ros_link', 'workstation address', any(a.split('/')[0] == self.ws_ip for a in ws),
                         f'{self.ws_iface} {" ".join(ws) or "no IPv4"} (expected {self.ws_ip})'))
        js = self._remote_ipv4(self.jetson_iface)
        out.append(Check('ros_link', 'jetson address', any(a.split('/')[0] == self.jetson_ip for a in js),
                         f'{self.jetson_iface} {" ".join(js) or "no IPv4"} (expected {self.jetson_ip})'))
        r = self.shell.run(['ping', '-c', '1', '-W', '2', '-I', self.ws_iface, self.jetson_ip], timeout=5)
        out.append(Check('ros_link', 'workstation -> jetson', r.ok, f'ping {self.jetson_ip} via {self.ws_iface}'))
        r = self.jetson.run(f'ping -c 1 -W 2 -I {shlex.quote(self.jetson_iface)} {shlex.quote(self.ws_ip)}', timeout=10)
        out.append(Check('ros_link', 'jetson -> workstation', r.ok, f'ping {self.ws_ip} via {self.jetson_iface}'))
        out.extend(self._profile_checks())
        out.append(self._discovery_check())
        if self.domain is not None:
            out.append(Check('ros_link', 'ROS domain', True, f'ROS_DOMAIN_ID={self.domain} (both ends must match)'))
        return out

    def _profile_checks(self) -> list[Check]:
        """Deployed profiles carry the physical addresses, so they are pinned by the
        hash recorded at commissioning (site file), not by the checked-in examples."""
        out = []
        for side, path, want in (('workstation', self.ws_profile, self.ws_profile_sha),
                                 ('jetson', self.jetson_profile, self.jetson_profile_sha)):
            if not path:
                continue
            if side == 'workstation':
                p = Path(path)
                got = hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None
            else:
                r = self.jetson.run(['sha256sum', path], timeout=10)
                got = r.stdout.split()[0] if r.ok and r.stdout else None
            ok = want is not None and got == want
            out.append(Check('ros_link', f'{side} DDS profile', ok,
                             f'{path} ' + ('matches' if ok else f'sha256 {got}, expected {want}')))
        return out

    # ------------------------------------------------------------ discovery
    CONTROLLER_SERVICE = '/prc/controller/exchange'
    _PROBE = (
        "import sys, rclpy\n"
        "from prc_interfaces.srv import Exchange\n"
        "rclpy.init(args=[]); n = rclpy.create_node('lease_acceptance_discovery_probe')\n"
        "ok = n.create_client(Exchange, sys.argv[1]).wait_for_service(timeout_sec=float(sys.argv[2]))\n"
        "print('SERVICE_VISIBLE' if ok else 'SERVICE_NOT_VISIBLE'); n.destroy_node(); rclpy.shutdown()\n"
        "sys.exit(0 if ok else 3)\n")

    def _prc_image(self) -> tuple[str, str]:
        """The site-selected PRC image the coordinator runs in (ID and platform),
        the same ``jetson.coordinator.image_*`` values the v8 launcher verifies."""
        from ..site import coordinator_image
        return coordinator_image(self.site)

    def _role(self) -> tuple[int, int]:
        """The cell role UID/GID, as for the coordinator (``site.role_ids``)."""
        from ..site import role_ids
        return role_ids(self.site)

    def service_visible(self, service: str = CONTROLLER_SERVICE, timeout: float = 15) -> tuple[bool, str]:
        """Can the Jetson discover ``service`` over the cable, the way the coordinator does?

        Runs a throwaway container from the coordinator's PRC image (the site's
        ID, checked with its platform first) with the coordinator's network, role
        UID/GID, DDS profile and ROS domain (read-only, no capabilities, no TEE
        device, only the profile file mounted). Nothing is sent to the service.
        """
        q = shlex.quote
        s = self.site
        release, sock = s.require('jetson.release_dir'), s.require('jetson.docker_socket')
        image, platform = self._prc_image()
        uid, gid = self._role()
        docker = f'DOCKER_HOST=unix://{q(sock)} {q(release)}/toolchain/bin/docker'
        want = f'{image} {"/".join(platform.split("/")[:2])}'
        cmd = (f'test "$({docker} image inspect --format {q("{{.Id}} {{.Os}}/{{.Architecture}}")} {q(image)})" = {q(want)} '
               f'|| {{ echo "PRC image {image} is not present as {platform}" >&2; exit 4; }}; '
               f'{docker} run --rm --network host --platform {q(platform)} '
               f'--user {uid}:{gid} --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp '
               f'--label lease-acceptance-discovery-probe '
               f'--mount type=bind,src={q(self.jetson_profile)},dst={q(self.jetson_profile)},readonly '
               f'--env ROS_DOMAIN_ID={int(self.domain)} --env FASTRTPS_DEFAULT_PROFILES_FILE={q(self.jetson_profile)} '
               f'--env ROS_LOG_DIR=/tmp --env HOME=/tmp '
               f'--env PYTHONPATH=/opt/prc_ros/prc_interfaces/lib/python3.12/site-packages:'
               f'/opt/ros/jazzy/lib/python3.12/site-packages:/opt/ros/jazzy/local/lib/python3.12/dist-packages '
               f'--env LD_LIBRARY_PATH=/opt/prc_ros/prc_interfaces/lib:/opt/ros/jazzy/lib '
               f'--entrypoint /opt/prc/bin/python {q(image)} -c {q(self._PROBE)} {q(service)} {timeout}')
        r = self.jetson.run(cmd, timeout=timeout + 60)
        visible = r.ok and 'SERVICE_VISIBLE' in r.stdout
        detail = 'visible from the Jetson' if visible else ((r.stdout + r.stderr).strip()[-300:] or 'not visible')
        return visible, detail

    def _discovery_check(self) -> Check:
        """Only meaningful while a controller runs; it is started per run."""
        from .controller import SERVER_PATTERN
        running = self.shell.run(['pgrep', '-f', SERVER_PATTERN], timeout=5).ok
        if not running:
            return Check('ros_link', 'controller discovery', True, 'skipped: no controller running (checked per run)')
        ok, detail = self.service_visible()
        return Check('ros_link', 'controller discovery', ok, f'{self.CONTROLLER_SERVICE} {detail}')

