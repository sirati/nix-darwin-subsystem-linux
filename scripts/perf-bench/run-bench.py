#!/usr/bin/env python3
"""Run exactly one workload per process, or compare serialized pairs."""

import argparse
import contextlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode

from browser_bench_server import Server

ROOT = Path(__file__).resolve().parent
HOME = Path.home()
SESSION = HOME / "Library/Caches/waycompose" / f"session-{os.getuid()}"
VK = {
    "vk-compute-alu": "256 dependent vector iterations per invocation",
    "vk-compute-bw": "32 MiB storage scale, read + write",
    "vk-draw-batch": "record, submit and rasterize 2,000 offscreen draws",
    "vk-upload-bw": "map, write, unmap and copy 32 MiB",
    "vk-sync-rtt": "empty submission to fence completion",
}
GL = {
    "draw-batch": "32 draws of 4,096 triangles",
    "frag-alu": "96 fullscreen sine iterations",
    "tex-upload": "1024² RGBA8 subimage upload",
}
GLES = {"gles-" + name: desc for name, desc in GL.items()}
WEB = {"webgl-" + name: desc for name, desc in GL.items()}
WEB.update(
    {
        "webgpu-compute-alu": VK["vk-compute-alu"],
        "webgpu-compute-bw": VK["vk-compute-bw"],
        "webgpu-render-tri": GL["draw-batch"],
    }
)
MARK = {
    tool + "-" + scene: tool + " scene, 3 seconds"
    for tool, scenes in [
        ("glmark2", "build texture shading terrain"),
        ("vkmark", "vertex texture shading cube desktop"),
    ]
    for scene in scenes.split()
}
TARGETS = {
    "native-mac": {**VK, **MARK},
    "hl-linux": {**VK, **MARK},
    "android-vk": VK,
    "android-apk": {**VK, **GLES},
    "mac-firefox": WEB,
    "hl-firefox": WEB,
    "android-browser": WEB,
}
PAIRS = {
    "vk-linux": ("native-mac", "hl-linux"),
    "vk-android": ("native-mac", "android-vk"),
    "browser-linux": ("mac-firefox", "hl-firefox"),
    "browser-android": ("mac-firefox", "android-browser"),
    "apk-vulkan": ("native-mac", "android-apk"),
}
PACKAGE = "org.waycompose.perf"


def setting(name, default):
    return os.path.expanduser(os.environ.get("BENCH_" + name, str(default)))


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("deadline exceeded")
    return seconds


@contextlib.contextmanager
def process(cmd, **kwargs):
    child = subprocess.Popen(
        cmd, start_new_session=True, stdin=subprocess.DEVNULL, **kwargs
    )
    try:
        yield child
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(child.pid, signal.SIGTERM)
        with contextlib.suppress(subprocess.TimeoutExpired):
            child.wait(timeout=0.5)
        with contextlib.suppress(ProcessLookupError):
            os.killpg(child.pid, signal.SIGKILL)
        child.wait()
        if child.stdout is not None:
            child.stdout.close()


def command(cmd, deadline, env=None):
    with process(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        env=env,
    ) as child:
        try:
            output = child.communicate(timeout=remaining(deadline))[0]
        except subprocess.TimeoutExpired:
            raise TimeoutError("process timeout") from None
        if child.returncode:
            raise RuntimeError(output.strip()[-600:] or f"exit {child.returncode}")
        return output


def json_line(text, test):
    for line in reversed(text.splitlines()):
        if line.startswith("{"):
            row = json.loads(line)
            if row.get("test") == test:
                return row
    raise ValueError("No matching JSON result: " + text[-300:])


def lepton(script, deadline):
    launcher = setting(
        "LEPTON",
        shutil.which("darwin-subsystem-linux-lepton") or HOME / ".local/bin/darwin-subsystem-linux-lepton",
    )
    if not shutil.which(launcher):
        raise RuntimeError(
            "darwin-subsystem-linux-lepton unavailable; install the launcher and boot the container"
        )
    return command([launcher, "shell", script], deadline)


def android(a, deadline, run_id):
    # The launcher binds this host directory at /data, including /data/local/tmp.
    lepton(
        "test \"$(getprop sys.boot_completed)\" = 1 || { echo 'Lepton not booted'; exit 1; }",
        deadline,
    )
    base = Path(
        os.environ.get(
            "HL_ANDROID_DIR", HOME / "Library/Caches/waycompose/android-arm64"
        )
    )
    tmp = Path(os.environ.get("HL_ANDROID_DATA", base / "data")) / "local/tmp"
    apk = a.target == "android-apk"
    src = ROOT / ("android-apk/wc-perf-bench.apk" if apk else "vk_microbench-android")
    with tempfile.NamedTemporaryFile(
        dir=tmp, prefix="wc-perf-", suffix=".apk" if apk else ""
    ) as f:
        with src.open("rb") as stream:
            shutil.copyfileobj(stream, f)
        f.flush()
        os.fchmod(f.fileno(), 0o644 if apk else 0o755)
        remote = "/data/local/tmp/" + Path(f.name).name
        if apk:
            install = lepton(f"pm install -r {remote}", deadline)
            if "Success" not in install:
                raise RuntimeError(install)
        else:
            # Close the writable descriptor before exec.
            f.file.close()
            return json_line(
                lepton(
                    f"exec {remote} --test {a.test} --width {a.width} --height {a.height}",
                    deadline,
                ),
                a.test,
            )
    try:
        output = lepton(
            f"am start -S -n {PACKAGE}/.Bench --es test {a.test} --es run_id {run_id} "
            f"--ei width {a.width} --ei height {a.height}",
            deadline,
        )
        if "Error" in output:
            raise RuntimeError(output)
        logs = lepton(
            f"while :; do logcat -d -v raw -s WCPerfBench:I | grep -m 1 {run_id} && break; "
            "sleep 0.2; done",
            deadline,
        )
        row = json_line(logs, a.test)
        if row.get("run_id") != run_id:
            raise ValueError("stale APK result")
        return row
    finally:
        lepton(f"am force-stop {PACKAGE}", time.monotonic() + 3)


def firefox(a, folder, url):
    hl = a.target == "hl-firefox"
    exe = (
        setting("HL_FIREFOX", HOME / ".local/bin/darwin-subsystem-linux-firefox")
        if hl
        else setting("MAC_FIREFOX", "/Applications/Firefox.app/Contents/MacOS/firefox")
    )
    profile = folder / "profile"
    profile.mkdir()
    prefs = {
        "browser.shell.checkDefaultBrowser": False,
        "browser.startup.page": 0,
        "browser.startup.homepage_override.mstone": "ignore",
        "browser.aboutwelcome.enabled": False,
        "datareporting.policy.dataSubmissionEnabled": False,
        "network.captive-portal-service.enabled": False,
        "network.connectivity-service.enabled": False,
        "app.normandy.enabled": False,
        "toolkit.telemetry.enabled": False,
        "app.update.auto": False,
        "browser.newtabpage.enabled": False,
    }
    (profile / "user.js").write_text(
        "".join(f'user_pref("{k}", {json.dumps(v)});\n' for k, v in prefs.items())
    )
    env = dict(
        os.environ,
        HOME=str(folder),
        XDG_CONFIG_HOME=str(folder / ".config"),
        XDG_CACHE_HOME=str(folder / ".cache"),
        XDG_DATA_HOME=str(folder / ".local/share"),
        MOZ_NO_REMOTE="1",
        MOZ_CRASHREPORTER_DISABLE="1",
        MOZ_DISABLE_AUTO_SAFE_MODE="1",
    )
    if hl:
        # mk-app scans all profiles in HOME. Share only the existing session endpoints.
        link = folder / "Library/Caches/waycompose" / SESSION.name
        link.parent.mkdir(parents=True)
        link.symlink_to(SESSION, target_is_directory=True)
        env["WC_HL_MACOS_APP_SEPARATION"] = "0"
        env["WC_MAC_FOLD_BUTTONS"] = "off"
    return [exe, "-no-remote", "-new-instance", "-profile", str(profile), url], env


def browser(a, deadline, run_id):
    with Server(run_id=run_id) as server:
        url = (
            server.url
            + "?"
            + urlencode(
                dict(test=a.test, width=a.width, height=a.height, run_id=run_id)
            )
        )
        if a.target == "android-browser":
            package = setting("ANDROID_BROWSER", "com.android.chrome")
            if not re.fullmatch(r"[a-zA-Z0-9_.]+", package):
                raise ValueError("Invalid browser package")
            if re.search(
                r"(?m)^\d+(?: +\d+)*$", lepton(f"pidof {package} || true", deadline)
            ):
                raise RuntimeError(
                    "Android browser already running; use a dedicated idle package"
                )
            try:
                output = lepton(
                    f"am start -a android.intent.action.VIEW -d {shlex.quote(url)} -p {package}",
                    deadline,
                )
                if "Error" in output:
                    raise RuntimeError(output)
                if not server.done.wait(remaining(deadline)):
                    raise TimeoutError("browser result timeout")
            finally:
                lepton(f"am force-stop {package}", time.monotonic() + 3)
        else:
            with tempfile.TemporaryDirectory(prefix="wc-perf-", dir="/tmp") as tmp:
                cmd, env = firefox(a, Path(tmp), url)
                with process(
                    cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                ) as child:
                    while not server.done.wait(min(0.1, remaining(deadline))):
                        if child.poll() is not None:
                            raise RuntimeError(
                                f"Firefox exited {child.returncode} before result"
                            )
        return server.result


def guest_prefix():
    if "BENCH_HL_EXEC" in os.environ:
        return shlex.split(os.environ["BENCH_HL_EXEC"])
    launcher = Path(setting("HL_FIREFOX", HOME / ".local/bin/darwin-subsystem-linux-firefox"))
    match = re.search(
        rb"(/nix/store/[\w.+-]+/bin/darwin-subsystem-linux-firefox-runner)\b", launcher.read_bytes()
    )
    if not match:
        raise RuntimeError(
            "Set BENCH_HL_EXEC to the mk-app runner plus session directory"
        )
    if not (SESSION / "sv-gpu").is_socket():
        raise RuntimeError("Start the HyperLinux Wayland/GPU session first")
    return [os.fsdecode(match[1]), str(SESSION)]


def score_mark(test, output, guest):
    clean = re.sub(r"\x1b\[[0-9;]*m", "", output)
    scores = re.findall(r"FPS:\s*([\d.]+)\s+FrameTime:\s*([\d.]+)\s*ms", clean)
    if len(scores) != 1:
        raise ValueError("Expected one scene score: " + clean[-300:])
    fps, ms = map(float, scores[0])
    sizes = re.findall(
        r"(?:Framebuffer Size|Swapchain Extent|BENCH_FRAMEBUFFER)\s*[:=]\s*(\d+)\s*x\s*(\d+)",
        clean,
        re.I,
    )
    if guest:
        sizes += re.findall(r"Surface Size:\s*(\d+)\s*x\s*(\d+)", clean, re.I)
        sizes += re.findall(
            r"zwp_linux_buffer_params_v1[@#]\d+\.create(?:_immed)?\((?:new id wl_buffer[@#]\d+, )?(\d+), (\d+),",
            clean,
        )
    if len(set(sizes)) > 1:
        raise ValueError("RESOLUTION_MISMATCH: multiple framebuffer sizes")
    w, h = map(int, sizes[0]) if sizes else (None, None)
    renderer = re.search(
        r"(?:GL_RENDERER|Device Name|DeviceName)\s*:\s*([^\n]+)", clean, re.I
    )
    return dict(
        test=test,
        status="pass",
        metric="throughput",
        unit="fps",
        throughput=fps,
        fps=fps,
        frame_time_ms=ms,
        render_width=w,
        render_height=h,
        renderer=renderer[1].strip() if renderer else None,
    )


def desktop(a, deadline):
    hl = a.target == "hl-linux"
    prefix = guest_prefix() if hl else []
    env = os.environ.copy()
    if hl:
        env["WC_MAC_FOLD_BUTTONS"] = "off"
        env.pop("BENCH_VULKAN_LIB", None)
        if "BENCH_HL_VULKAN_LIB" in env:
            env["BENCH_VULKAN_LIB"] = env["BENCH_HL_VULKAN_LIB"]
    if a.test in MARK:
        tool, scene = a.test.split("-", 1)
        default = "glmark2-es2-wayland" if hl and tool == "glmark2" else tool
        override = ("HL_" if hl else "MAC_") + tool.upper()
        if hl and "BENCH_" + override not in env:
            candidates = sorted(
                Path("/nix/store").glob(f"*-{tool}-[0-9]*/bin/{default}")
            )
            if len(candidates) == 1:
                default = str(candidates[0])
        exe = setting(override, default)
        cmd = prefix + [
            exe,
            "--size",
            f"{a.width}x{a.height}",
            "-b",
            scene + ":duration=3.0",
        ]
        if hl and tool == "vkmark":
            cmd += ["--winsys", "wayland"]
            env["WAYLAND_DEBUG"] = "client"
        return score_mark(a.test, command(cmd, deadline, env), hl)
    exe = setting(
        "HL_VK" if hl else "MAC_VK",
        ROOT / ("vk_microbench-linux" if hl else "vk_microbench-mac"),
    )
    with contextlib.ExitStack() as stack:
        if hl and "BENCH_HL_VK" not in env:
            # mk-app exposes /tmp, /Users and /nix/store to the guest.
            tmp = stack.enter_context(
                tempfile.TemporaryDirectory(prefix="wc-vk-", dir="/tmp")
            )
            exe = shutil.copy(exe, tmp)
        cmd = prefix + [
            exe,
            "--test",
            a.test,
            "--width",
            str(a.width),
            "--height",
            str(a.height),
        ]
        return json_line(command(cmd, deadline, env), a.test)


def value(row):
    x = row["median_ms"] * 1000 if row["metric"] == "latency" else row["throughput"]
    if not math.isfinite(x) or x <= 0:
        raise ValueError("Invalid measurement")
    return x


def delta(baseline, target):
    for key in ("render_width", "render_height"):
        if not baseline.get(key) or baseline[key] != target.get(key):
            raise ValueError("RESOLUTION_MISMATCH")
    for key in ("test", "metric", "unit"):
        if baseline[key] != target[key]:
            raise ValueError(f"{key} mismatch")
    b, t = value(baseline), value(target)
    return (t - b) / b * 100


def measure(a):
    try:
        deadline = time.monotonic() + (a.timeout or (45 if a.test in WEB else 30))
        token = secrets.token_hex(12)
        if a.test in WEB:
            row = browser(a, deadline, token)
        elif a.target.startswith("android"):
            row = android(a, deadline, token)
        else:
            row = desktop(a, deadline)
        if row["test"] != a.test:
            raise ValueError("Wrong result test")
        if row["status"] == "pass":
            value(row)
            size = (row.get("render_width"), row.get("render_height"))
            if size != (a.width, a.height):
                row.update(
                    status="error",
                    error="RESOLUTION_UNVERIFIED"
                    if None in size
                    else f"RESOLUTION_MISMATCH {size}",
                )
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as e:
        row = dict(test=a.test, status="error", error=str(e))
    row["target"] = a.target
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true")
    sub = parser.add_subparsers(dest="action")
    run = sub.add_parser("run")
    run.add_argument("--target", required=True, choices=TARGETS)
    compare = sub.add_parser("compare")
    compare.add_argument("--pair", required=True, choices=PAIRS)
    compare.add_argument("--threshold-pct", type=float, default=1.0)
    for p in (run, compare):
        p.add_argument("--test", required=True)
        p.add_argument("--width", type=int, default=1280)
        p.add_argument("--height", type=int, default=720)
        p.add_argument("--timeout", type=float)
        p.add_argument("--json-out", type=Path)
    a = parser.parse_args()
    if a.list:
        for name, desc in {**VK, **WEB, **GLES, **MARK}.items():
            print(f"{name:24} {desc}")
        return 0
    if not a.action:
        parser.error("choose run, compare or --list")
    if not (0 < a.width <= 16384 and 0 < a.height <= 16384):
        parser.error("invalid size")
    if a.timeout is not None and (not math.isfinite(a.timeout) or a.timeout <= 0):
        parser.error("invalid timeout")
    if a.action == "run":
        if a.test not in TARGETS[a.target]:
            parser.error("test unavailable for target")
        result = measure(a)
        print(json.dumps(result))
        summary = (
            f"{value(result):.6g} {result['unit']}"
            if result["status"] == "pass"
            else result.get("error") or result.get("reason")
        )
        print(f"{a.target} {a.test} {result['status']} {summary}", file=sys.stderr)
        code = int(result["status"] == "error")
    else:
        if not math.isfinite(a.threshold_pct) or a.threshold_pct < 0:
            parser.error("invalid threshold")
        base, target = PAIRS[a.pair]
        tests = [t for t in TARGETS[base] if t in TARGETS[target]]
        if a.test != "all":
            if a.test not in tests:
                parser.error("test unavailable for pair")
            tests = [a.test]
        print(
            f"{base} vs {target} at {a.width}x{a.height}, tolerance ±{a.threshold_pct}%"
        )
        print(
            f"{'test':24} {'baseline':>13} {'target':>13} {'unit':16} {'delta':>10}  verdict"
        )
        result, code = [], 0
        for test in tests:
            a.test = test
            a.target = base
            b = measure(a)
            a.target = target
            t = measure(a)
            entry = dict(baseline=b, target=t)
            result.append(entry)
            if b["status"] != "pass" or t["status"] != "pass":
                entry["verdict"] = (
                    "ERROR" if "error" in (b["status"], t["status"]) else "SKIP"
                )
                print(
                    f"{test:24} {entry['verdict']} "
                    + " ".join(
                        f"{r['target']} {r.get('error') or r.get('reason')}"
                        for r in (b, t)
                        if r["status"] != "pass"
                    )
                )
                code = 1
                continue
            try:
                change = delta(b, t)
            except ValueError as exc:
                entry["verdict"] = str(exc)
                print(f"{test:24} {exc}")
                code = 1
                continue
            verdict = "PASS" if abs(change) <= a.threshold_pct else "OUTSIDE"
            entry.update(delta_pct=change, verdict=verdict)
            print(
                f"{test:24} {value(b):13.6g} {value(t):13.6g} {b['unit']:16} {change:+9.4f}%  {verdict}",
                flush=True,
            )
            if verdict != "PASS":
                code = 1
    if a.json_out:
        a.json_out.write_text(json.dumps(result, indent=2) + "\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
