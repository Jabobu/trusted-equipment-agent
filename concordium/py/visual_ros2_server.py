#!/usr/bin/env python3
"""Serve the pinned PRC byte interface and publish observations between commands."""
import argparse
import asyncio
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from threading import Thread
import time
import traceback
from unittest.mock import patch
import zlib


def encode_bounded_jpeg(png_path, max_bytes=256 * 1024):
    """Return a bounded RGB JPEG, preserving the aspect ratio when downscaling."""
    from PIL import Image

    with Image.open(png_path) as source:
        image = source.convert("RGB")
    while True:
        for quality in (90, 75, 60, 45, 30):
            with BytesIO() as buffer:
                image.save(buffer, format="JPEG", quality=quality)
                data = buffer.getvalue()
            if len(data) <= max_bytes:
                if not (data.startswith(b"\xff\xd8") and data.endswith(b"\xff\xd9")):
                    raise ValueError("JPEG encoder returned an incomplete image")
                return data
        if image.size == (1, 1):
            raise ValueError("JPEG cannot fit the requested byte limit")
        image = image.resize(tuple(max(1, n // 2) for n in image.size), Image.LANCZOS)


class SnapshotError(RuntimeError):
    """The image could not be captured, encoded or published."""


@contextmanager
def _image_io():
    try:
        yield
    except Exception as exc:
        raise SnapshotError(str(exc)) from exc


@contextmanager
def _frame_directory(parent):
    with _image_io():
        directory = TemporaryDirectory(dir=parent)
    try:
        yield Path(directory.name)
    finally:
        # A cleanup error must never mask a guard or physics failure.
        unwinding = sys.exc_info()[0] is not None
        try:
            directory.cleanup()
        except OSError as exc:
            if not unwinding:
                raise SnapshotError(str(exc)) from exc


def _capture_png(viewport_api, png_path, pump, timeout):
    from omni.kit.viewport.utility import capture_viewport_to_file
    from tools.scene_recording import inspect_png

    deadline = time.monotonic() + timeout
    with _image_io():
        helper = capture_viewport_to_file(viewport_api, file_path=str(png_path))
        future = asyncio.ensure_future(helper.wait_for_result(completion_frames=30))
    try:
        while time.monotonic() < deadline:
            if future.done():
                if future.cancelled():
                    raise SnapshotError("Viewport capture was cancelled")
                with _image_io():
                    result = future.result()
                if not result:
                    raise SnapshotError("Viewport capture returned empty result")
                with _image_io():
                    try:
                        inspect_png(png_path)
                        return
                    except (OSError, ValueError, zlib.error):
                        pass  # Kit can complete the future before finishing the file.
            pump()
        raise SnapshotError("Viewport did not produce a complete scene PNG")
    finally:
        if not future.done():
            future.cancel()


def _physical_state(backend, scene):
    return dict(physics_step=int(backend._world.current_time_step_index),
                sim_time=float(backend._world.current_time), backend_steps=backend._steps,
                positions=backend._read_vector(backend._robot.get_joint_positions),
                velocities=backend._read_vector(backend._robot.get_joint_velocities),
                objects=scene.observe())


@contextmanager
def _paused_capture(timeline, read_state, before):
    if timeline.is_stopped():
        raise RuntimeError("Cannot capture a stopped scene")
    playing = timeline.is_playing()
    try:
        timeline.pause()
        timeline.commit()
        if timeline.is_playing():
            raise RuntimeError("Timeline did not pause")
        yield
        if read_state() != before:
            raise RuntimeError("Physics changed during paused capture")
    finally:
        if playing:
            # World.play() takes a step. Commit the timeline change without any Kit update.
            timeline.play()
            timeline.commit()
        if read_state() != before or timeline.is_playing() != playing:
            raise RuntimeError("Restoring the timeline changed scene state")


def _snapshot(label, args, app, backend, scene, viewport, visual_guard):
    started = time.monotonic()

    def read_state():
        return _physical_state(backend, scene)

    before = read_state()
    timeout = 300 if label == "setup" else 20
    with _frame_directory(args.output) as directory:
        png = directory / "frame.png"
        try:
            if visual_guard is not None:
                _capture_png(viewport.viewport_api, png, lambda: visual_guard.pump(backend._steps), timeout)
            else:
                import omni.timeline
                with _paused_capture(omni.timeline.get_timeline_interface(), read_state, before):
                    backend._world.render()
                    for _ in range(60 if label == "setup" else 2):
                        app.update()
                    _capture_png(viewport, png, app.update, timeout)
        finally:
            after = read_state()
            if after != before:
                raise RuntimeError("Viewport capture changed scene state")
        captured_at = datetime.now(timezone.utc).isoformat()
        with _image_io():
            data = encode_bounded_jpeg(png)

    path = args.snapshot_file or args.output / "latest.jpg"
    record = dict(label=label, mode=args.mode, physics_step_before=before["physics_step"],
                  physics_step_after=after["physics_step"], physics_advanced=False, bytes=len(data),
                  sha256=sha256(data).hexdigest(), capture_seconds=time.monotonic() - started,
                  captured_at_utc=captured_at)
    with _image_io():
        temp = NamedTemporaryFile(dir=path.parent, delete=False)
        try:
            with temp:
                temp.write(data)
            with (args.output / "snapshots.jsonl").open("a") as stream:
                stream.write(json.dumps(record) + "\n")
            os.replace(temp.name, path)
        finally:
            Path(temp.name).unlink(missing_ok=True)


def _serve_exchanges(rclpy, exchange, app, viewport, backend, visual_guard, capture):
    last_captured_step = backend._steps
    moves = 0
    while rclpy.ok():
        if not app.is_running() or (visual_guard is not None and not viewport.visible):
            break
        handled = exchange.pump_once(timeout=0.05)
        if handled and backend._steps > last_captured_step:
            moves += 1
            try:
                capture(f"move-{moves}")
            except SnapshotError as exc:
                print(f"Snapshot warning after move-{moves}: {exc}", file=sys.stderr, flush=True)
            last_captured_step = backend._steps
        elif not handled and visual_guard is not None:
            visual_guard.pump(backend._steps)


def _run(args, app, viewport, visual_runtime):
    from cryptography.hazmat.primitives.serialization import load_der_public_key, load_pem_private_key
    from isaacsim.core.version import get_version
    import rclpy
    from rclpy.executors import MultiThreadedExecutor
    from protected_robot_controller.controller import Controller
    from protected_robot_controller.interface import ControllerInterface
    from protected_robot_controller.protocol import public_bytes
    from protected_robot_controller.simulation._backend import _IsaacRobotBackend
    from tools.ros2_endpoint import MainThreadExchange, make_service
    from tools.ros2_server import RecordingInterface
    from tools.run_scene_examples import ExampleBackend
    from tools.runtime_provenance import current_runtime
    from tools.scene_faults import NativeAcquisitionInterruption, constrain_arm_joint
    from tools.scene_fixture import ManipulationScene, execution_guard, read_configuration, write_json

    version = list(get_version())
    if not version or version[0].split("-")[0].split("+")[0] != "6.0.0" or sys.version_info[:2] != (3, 12):
        raise RuntimeError(f"Expected Isaac Sim 6.0.0 and Python 3.12, observed {version} and {sys.version}")
    rmw = rclpy.get_rmw_implementation_identifier()
    if (os.environ.get("ROS_DISTRO") != "jazzy" or rmw != "rmw_fastrtps_cpp"
            or os.environ.get("FASTDDS_BUILTIN_TRANSPORTS") != "UDPv4"):
        raise RuntimeError("ROS 2 Jazzy, rmw_fastrtps_cpp and UDPv4 are required")
    authority = load_der_public_key(args.authority_public_der.read_bytes())
    evidence = load_pem_private_key(args.evidence_private_pem.read_bytes(), password=None)
    profile, _ = read_configuration()
    camera = profile["camera"]
    scene = ManipulationScene(profile, camera=True, empty_grasp=args.scenario == "missed_grasp")
    with ExitStack() as stack:
        backend = _IsaacRobotBackend(setup_scene=scene.build)
        stack.callback(backend.close)
        fault = {"scenario": args.scenario}
        if args.scenario == "obstructed":
            fault["constraint"] = constrain_arm_joint(backend)
        stack.enter_context(execution_guard(backend, scene))
        visual_guard = None
        if args.mode == "visual":
            from isaacsim.core.utils.viewports import set_camera_view
            from tools.scene_visual import VisualGuard

            # Keep the capture at the calibrated resolution and flush to top-left
            # before VisualGuard arms (moving the inner window later trips the guard).
            viewport.viewport_widget.expand_viewport = False
            viewport.viewport_widget.resolution = tuple(camera["resolution"])
            if hasattr(viewport, "position_x") and hasattr(viewport, "position_y"):
                viewport.position_x = 0
                viewport.position_y = 0
            set_camera_view(eye=camera["eye_m"], target=camera["target_m"])
            visual_guard = VisualGuard(app, backend, scene, viewport)
            backend._visual_guard = visual_guard
            stack.callback(setattr, backend, "_visual_guard", None)
            stack.callback(visual_guard.close)
            for _ in range(30):
                visual_guard.pump(backend._steps)
        else:
            from omni.kit.viewport.utility import get_active_viewport

            viewport = get_active_viewport()
            if viewport is None:
                raise RuntimeError("No offscreen Isaac viewport")
            viewport.updates_enabled = True
            viewport.resolution = tuple(camera["resolution"])
            viewport.camera_path = camera["prim"]

        def capture(label):
            _snapshot(label, args, app, backend, scene, viewport, visual_guard)

        capture("setup")
        acquisition = None
        if args.scenario == "incomplete":
            acquisition = NativeAcquisitionInterruption(backend)
            stack.enter_context(acquisition)
        observed = ExampleBackend(backend, scene, acquisition)
        original_write = backend._write_targets

        def write_targets(target):
            original_write(target)
            observed.target_writes.append({"physics_step": int(backend._world.current_time_step_index),
                                           "targets": list(target)})

        stack.enter_context(patch.object(backend, "_write_targets", write_targets))
        controller = Controller(authority, evidence, observed)
        interface = RecordingInterface(ControllerInterface(controller), controller, observed,
                                       args.output, args.scenario, acquisition)
        exchange = MainThreadExchange(interface)
        rclpy.init(args=[])
        stack.callback(rclpy.try_shutdown)
        node = rclpy.create_node("prc_controller")
        stack.callback(node.destroy_node)
        make_service(node, exchange)
        executor = MultiThreadedExecutor(num_threads=2)
        executor.add_node(node)
        thread = Thread(target=executor.spin, daemon=True)
        thread.start()
        stack.callback(thread.join, timeout=5)
        stack.callback(executor.shutdown, timeout_sec=5)
        write_json(args.output / "setup.json", {
            "fault": fault, "profile": profile, "visual_runtime": visual_runtime,
            "authority_public_der_sha256": sha256(public_bytes(authority)).hexdigest(),
            "evidence_public_der_sha256": sha256(public_bytes(evidence.public_key())).hexdigest(),
            "ros_distro": os.environ["ROS_DISTRO"], "rmw_implementation": rmw,
            "isaac_version": version, "python_version": sys.version, "runtime_identity": current_runtime(),
            "fastdds_builtin_transports": os.environ["FASTDDS_BUILTIN_TRANSPORTS"],
            "ros_domain_id": os.environ.get("ROS_DOMAIN_ID", "0"),
        })
        print("PRC_ROS_READY /prc/controller/exchange", flush=True)
        try:
            _serve_exchanges(rclpy, exchange, app, viewport, backend, visual_guard, capture)
        except RuntimeError as exc:
            # A close event may arrive during an idle render or a snapshot pump.
            if (visual_guard is None or str(exc) not in ("Visual window closed", "Visual viewport closed")
                    or (app.is_running() and viewport.visible)):
                raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authority-public-der", type=Path, required=True)
    parser.add_argument("--evidence-private-pem", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--scenario", choices=("normal", "missed_grasp", "obstructed", "incomplete"), default="normal")
    parser.add_argument("--mode", choices=("visual", "headless-snapshots"), required=True)
    parser.add_argument("--snapshot-file", type=Path)
    args = parser.parse_args()
    visual = args.mode == "visual"
    if visual and not os.environ.get("DISPLAY"):
        parser.error("visual mode requires DISPLAY")
    args.output.mkdir(parents=True, exist_ok=False)
    options = dict(headless=not visual, fast_shutdown=True, multi_gpu=False, disable_viewport_updates=False,
                   width=1200, height=900, window_width=1200, window_height=900, enable_crashreporter=False)
    app = viewport = visual_runtime = None
    code = 1
    try:
        with ExitStack() as startup:
            with patch.object(sys, "argv", sys.argv[:1]):
                from isaacsim import SimulationApp
                if visual:
                    from tools.scene_visual import configure_viewport, visual_experience, visual_metadata
                    options["extra_args"] = ["--/persistent/renderer/startupMessageDisplayed=true"]
                    experience = startup.enter_context(visual_experience())
                    visual_runtime = visual_metadata(experience)
                    app = SimulationApp(options, experience=str(experience))
                    viewport = configure_viewport()
                else:
                    app = SimulationApp(options)
            _run(args, app, viewport, visual_runtime)
        code = 0
    except KeyboardInterrupt:
        code = 0
    except Exception:
        traceback.print_exc()
    finally:
        if app is not None:
            app.close(wait_for_replicator=False, skip_cleanup=False, exit_code=code)
    return code


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    raise SystemExit(main())
