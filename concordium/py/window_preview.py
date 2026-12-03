"""Capture a single controller-owned X11 window from outside Isaac Sim."""
import ctypes as C
import os
import re
import signal
import subprocess
import sys
from threading import Event, Lock, Thread
import time


def _child_env(env):
    return {k: v for k, v in (os.environ if env is None else env).items()
            if k not in ("RELAY_TOKEN", "SSHPASS", "JETSON_SSH_PASSWORD")}


# Only the capture subprocess calls Xlib. X protocol and connection errors
# may terminate that process without interrupting the relay or the move.
class _ClientSpec(C.Structure):
    _fields_ = [("client", C.c_ulong), ("mask", C.c_uint)]


class _ClientId(C.Structure):
    _fields_ = [("spec", _ClientSpec), ("length", C.c_long), ("value", C.c_void_p)]


class _ClassHint(C.Structure):
    _fields_ = [("name", C.c_void_p), ("wm_class", C.c_void_p)]


class _Image(C.Structure):
    # Prefix of XImage through bits_per_pixel.
    _fields_ = [(k, C.c_int) for k in ("width", "height", "xoffset", "format")] + [
        ("data", C.c_void_p)] + [(k, C.c_int) for k in (
            "byte_order", "bitmap_unit", "bitmap_bit_order", "bitmap_pad", "depth",
            "bytes_per_line", "bits_per_pixel")]


def _bind(lib, name, result, *args):
    fn = getattr(lib, name)
    fn.restype, fn.argtypes = result, args
    return fn


class _Display:
    def __init__(self, name):
        x = C.CDLL("libX11.so.6")
        res = C.CDLL("libXRes.so.1")
        composite = C.CDLL("libXcomposite.so.1")
        ptr, xid, integer, uint = C.c_void_p, C.c_ulong, C.c_int, C.c_uint
        self.close = _bind(x, "XCloseDisplay", integer, ptr)
        self.grab = _bind(x, "XGrabServer", integer, ptr)
        self.ungrab = _bind(x, "XUngrabServer", integer, ptr)
        self.sync = _bind(x, "XSync", integer, ptr, integer)
        self.events = _bind(x, "XPending", integer, ptr)
        self.select = _bind(x, "XSelectInput", integer, ptr, xid, C.c_long)
        self.class_hint = _bind(x, "XGetClassHint", integer, ptr, xid, C.POINTER(_ClassHint))
        self.free = _bind(x, "XFree", integer, ptr)
        self.query_ids = _bind(res, "XResQueryClientIds", integer, ptr, C.c_long, C.POINTER(_ClientSpec),
                               C.POINTER(C.c_long), C.POINTER(C.POINTER(_ClientId)))
        self.client_pid = _bind(res, "XResGetClientPid", integer, C.POINTER(_ClientId))
        self.free_ids = _bind(res, "XResClientIdsDestroy", None, C.c_long, C.POINTER(_ClientId))
        self.redirect = _bind(composite, "XCompositeRedirectWindow", None, ptr, xid, integer)
        self.name_pixmap = _bind(composite, "XCompositeNameWindowPixmap", xid, ptr, xid)
        self.geometry = _bind(x, "XGetGeometry", integer, ptr, xid, C.POINTER(xid),
                              C.POINTER(integer), C.POINTER(integer), *([C.POINTER(uint)] * 4))
        self.get_image = _bind(x, "XGetImage", C.POINTER(_Image), ptr, xid, integer, integer,
                               uint, uint, xid, integer)
        self.destroy_image = _bind(x, "XDestroyImage", integer, C.POINTER(_Image))
        self.conn = _bind(x, "XOpenDisplay", ptr, C.c_char_p)(os.fsencode(name))
        if not self.conn:
            raise OSError("cannot open X display")

    def owner_pid(self, xid):
        spec = _ClientSpec(xid, 2)  # XRES_CLIENT_ID_LOCAL_CLIENT_PID_MASK
        count, ids = C.c_long(), C.POINTER(_ClientId)()
        if self.query_ids(self.conn, 1, C.byref(spec), C.byref(count), C.byref(ids)) != 0:
            return None
        try:
            if count.value == 1 and ids:
                pid = self.client_pid(ids)
                return pid if pid > 0 else None
        finally:
            self.free_ids(count, ids)
        return None

    def controller_class(self, xid):
        hint = _ClassHint()
        if not self.class_hint(self.conn, xid, C.byref(hint)):
            return False
        try:
            return any(field and any(label in C.string_at(field) for label in (b"IsaacSim", b"Omniverse Kit"))
                       for field in (hint.name, hint.wm_class))
        finally:
            self.free(hint.name)
            self.free(hint.wm_class)

    def size(self, drawable):
        root, left, top = C.c_ulong(), C.c_int(), C.c_int()
        width, height, border, depth = (C.c_uint() for _ in range(4))
        if not self.geometry(self.conn, drawable, *(C.byref(v) for v in
                             (root, left, top, width, height, border, depth))):
            raise ValueError("unknown drawable")
        if drawable == root.value or depth.value not in (24, 32) or not 0 < width.value * height.value <= 16777216:
            raise ValueError("unsupported drawable")
        return width.value, height.value

    def pixels(self, pixmap, width, height):
        image = self.get_image(self.conn, pixmap, 0, 0, width, height, ~0, 2)  # AllPlanes, ZPixmap
        if not image:
            raise ValueError("pixmap unavailable")
        try:
            raw = image.contents
            if raw.byte_order != 0 or raw.bits_per_pixel != 32 or raw.bytes_per_line != width * 4:
                raise ValueError("unsupported XImage layout")
            return C.string_at(raw.data, raw.bytes_per_line * height)
        finally:
            self.destroy_image(image)


def _owned_window(pgid, display, candidates):
    matches = []
    for xid in candidates:
        if not 0 < xid <= 0xffffffff:
            continue
        pid = display.owner_pid(xid)
        try:
            if pid and os.getpgid(pid) == pgid and display.controller_class(xid):
                matches.append(xid)
        except ProcessLookupError:
            continue
    return matches[0] if len(matches) == 1 else None


def _discover(pgid):
    clients = subprocess.run(["xprop", "-root", "_NET_CLIENT_LIST"], check=True,
                             capture_output=True, timeout=3).stdout
    candidates = {int(value, 16) for value in re.findall(rb"\b0x[0-9a-fA-F]+\b", clients)}
    display = _Display(os.environ["DISPLAY"])
    try:
        return _owned_window(pgid, display, candidates)
    finally:
        display.close(display.conn)


def find_controller_window(pgid, *, env=None):
    env = _child_env(env)
    if not env.get("DISPLAY"):
        return None
    # A stale window or an unavailable extension can trigger Xlib's fatal
    # error handler. Keep discovery as well as capture out of the relay.
    try:
        result = subprocess.run([sys.executable, "-B", os.path.abspath(__file__), "--find", str(pgid)],
                                env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=4, check=True)
        xid = result.stdout.strip()
        return xid.decode("ascii") if re.fullmatch(rb"0x[1-9a-f][0-9a-f]{0,7}", xid) else None
    except (OSError, subprocess.SubprocessError):
        return None


def _capture(pgid, xid, fps):
    if not os.environ.get("DISPLAY") or fps <= 0:
        return
    display = _Display(os.environ["DISPLAY"])
    conn = display.conn
    try:
        # Pin a private reference to this window's backing pixmap while the
        # server serializes ownership checks and naming against XID reuse.
        display.grab(conn)
        try:
            if _owned_window(pgid, display, [xid]) is None:
                return
            display.size(xid)  # Explicitly reject roots, including other screens.
            display.redirect(conn, xid, 0)  # CompositeRedirectAutomatic
            display.select(conn, xid, 1 << 17)  # StructureNotifyMask
            pixmap = display.name_pixmap(conn, xid)
            width, height = display.size(pixmap)
        finally:
            display.ungrab(conn)
            display.sync(conn, 0)

        cmd = ["gst-launch-1.0", "-q", "fdsrc", "fd=0", "!", "rawvideoparse", "format=bgrx",
               f"width={width}", f"height={height}", f"framerate={fps}/1", "!", "videoconvert",
               "!", "videoscale", "add-borders=true", "!", "video/x-raw,format=I420,width=640,height=480,pixel-aspect-ratio=1/1",
               "!", "jpegenc", "quality=80", "!", "multipartmux", "boundary=frame", "!", "fdsink", "fd=1", "sync=false"]
        # gst inherits the helper's process group and stdout. Its only input is
        # raw pixel data. It cannot open the display or select another window.
        encoder_env = dict(os.environ)
        encoder_env.pop("DISPLAY", None)
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, env=encoder_env) as encoder:
            while not display.events(conn):
                start = time.monotonic()
                encoder.stdin.write(display.pixels(pixmap, width, height))
                encoder.stdin.flush()
                time.sleep(max(0, start + 1 / fps - time.monotonic()))
    finally:
        display.close(conn)


def iter_multipart_jpegs(stream, boundary=b"frame", max_bytes=256 * 1024):
    """Read length-delimited parts without buffering oversized payloads or lines."""
    if max_bytes < 1:
        raise ValueError("max_bytes must be positive")
    delimiter = b"--" + boundary
    chunk_size = min(max_bytes, 8192)

    def readline():
        line = bytearray()
        while True:
            chunk = stream.readline(chunk_size)
            if not chunk:
                return None
            if len(line) <= 4096:
                line.extend(chunk)
            if chunk.endswith(b"\n"):
                return bytes(line).rstrip(b"\r\n") if len(line) <= 4096 else b"?"

    in_headers = False
    while (line := readline()) is not None:
        if line == delimiter + b"--":
            return
        if line == delimiter:
            in_headers, malformed, length = True, False, None
        elif in_headers and line:
            key, sep, value = line.partition(b":")
            if not sep:
                malformed = True
            elif key.lower() == b"content-length":
                value = value.strip()
                if length is None and value.isdigit() and len(value) <= 19:
                    length = int(value)
                else:
                    malformed, length = True, 0
        elif in_headers:
            in_headers = False
            if malformed or not length or length > max_bytes:
                continue  # Scan bounded lines for the next delimiter.
            remaining = length
            frame = bytearray()
            while remaining:
                chunk = stream.read(min(remaining, max_bytes))
                if not chunk:
                    return
                frame.extend(chunk)
                remaining -= len(chunk)
            yield bytes(frame)


class WindowPreview:
    def __init__(self, pgid, on_frame, *, validator, env=None, fps=1):
        self.pgid, self.on_frame, self.validator = pgid, on_frame, validator
        self.env, self.fps = _child_env(env), fps
        self.stopped = Event()
        self.cleanup_lock = Lock()
        self.reaped = False
        self.proc = self.reader = None

    def start(self):
        if self.proc is not None or self.stopped.is_set():
            return
        try:
            xid = find_controller_window(self.pgid, env=self.env)
            if xid is None:
                print("Window preview unavailable: no unique controller window", file=sys.stderr)
                return
            cmd = [sys.executable, "-B", os.path.abspath(__file__), str(self.pgid), xid, str(self.fps)]
            self.proc = subprocess.Popen(cmd, env=self.env, stdout=subprocess.PIPE,
                                         stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                         start_new_session=True)
            self.reader = Thread(target=self._read, name="window-preview", daemon=True)
            self.reader.start()
        except Exception as exc:
            print(f"Window preview unavailable: {type(exc).__name__}", file=sys.stderr)
            self.stop()

    def _read(self):
        first = True
        try:
            for frame in iter_multipart_jpegs(self.proc.stdout):
                if self.stopped.is_set():
                    break
                first = False
                try:
                    if self.validator(frame) is False:
                        continue
                except ValueError:
                    continue
                if not self.stopped.is_set():
                    self.on_frame(frame)
            if first and not self.stopped.is_set():
                print("Window preview unavailable: capture ended before the first frame", file=sys.stderr)
        except Exception as exc:
            if not self.stopped.is_set():
                print(f"Window preview stopped: {type(exc).__name__}", file=sys.stderr)
        finally:
            self._reap()
            self.proc.stdout.close()

    def _reap(self):
        with self.cleanup_lock:
            if self.reaped:
                return
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(self.proc.pid, sig)
                except ProcessLookupError:
                    pass
            self.proc.wait()
            self.reaped = True

    def stop(self):
        self.stopped.set()
        if self.proc is not None:
            self._reap()
            if self.reader and self.reader.ident is not None:
                self.reader.join()
            else:
                self.proc.stdout.close()

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc_info):
        self.stop()


if __name__ == "__main__":
    if sys.argv[1] == "--find":
        xid = _discover(int(sys.argv[2]))
        if xid is not None:
            print(hex(xid))
    else:
        _capture(int(sys.argv[1]), int(sys.argv[2], 16), int(sys.argv[3]))
