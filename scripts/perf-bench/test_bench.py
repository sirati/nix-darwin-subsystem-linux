import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.request import urlopen, Request

ROOT = Path(__file__).resolve().parent
bench = runpy.run_path(str(ROOT / "run-bench.py"))


class TestBench(unittest.TestCase):
    def test_server(self):
        with subprocess.Popen(
            [sys.executable, ROOT / "browser_bench_server.py", "--timeout", "4"],
            stdout=subprocess.PIPE,
            text=True,
        ) as server:
            url = server.stdout.readline().strip()
            with urlopen(url + "?test=webgl-frag-alu", timeout=2) as page:
                self.assertIn(b"gl.finish()", page.read())
            data = {"test": "webgl-frag-alu", "status": "pass", "median_ms": 1.5}
            request = Request(
                url.replace("bench.html", "result"),
                data=json.dumps(data).encode(),
                headers={"Content-Type": "application/json"},
            )
            with urlopen(request, timeout=2) as response:
                self.assertEqual(response.status, 204)
            output = server.communicate(timeout=3)[0]
            self.assertEqual(server.returncode, 0)
            self.assertEqual(json.loads(output), data)

    def test_delta(self):
        base = dict(
            test="vk-sync-rtt",
            metric="latency",
            unit="us",
            median_ms=100,
            render_width=1280,
            render_height=720,
        )
        delta = bench["delta"]
        self.assertEqual(delta(base, dict(base, median_ms=101)), 1)
        base.update(
            test="vk-compute-bw", metric="throughput", unit="GB/s", throughput=80
        )
        self.assertEqual(delta(base, dict(base, throughput=78)), -2.5)
        for width in (2560, None):
            with self.assertRaisesRegex(ValueError, "RESOLUTION_MISMATCH"):
                delta(base, dict(base, render_width=width))

    def test_mark(self):
        output = "[cube] duration=3.0: FPS: 1234 FrameTime: 0.810 ms"
        parse = bench["score_mark"]
        self.assertIsNone(parse("vkmark-cube", output, False)["render_width"])
        row = parse("vkmark-cube", "BENCH_FRAMEBUFFER=1280x720\n" + output, False)
        self.assertEqual(
            (row["fps"], row["frame_time_ms"], row["render_width"]), (1234, 0.810, 1280)
        )
        row = parse(
            "vkmark-cube",
            "zwp_linux_buffer_params_v1#3.create_immed(new id wl_buffer#5, 800, 600, 0, 0)\n"
            + output,
            True,
        )
        self.assertEqual(row["render_height"], 600)
        row = parse(
            "glmark2-shading", "Surface Size: 1280x720 windowed\n" + output, True
        )
        self.assertEqual(row["render_width"], 1280)

    def test_profiles(self):
        for target in ("mac-firefox", "hl-firefox"):
            with tempfile.TemporaryDirectory() as tmp:
                cmd, env = bench["firefox"](
                    argparse.Namespace(target=target), Path(tmp), "http://127.0.0.1/"
                )
                self.assertEqual(env["HOME"], tmp)
                self.assertEqual(cmd[cmd.index("-profile") + 1], tmp + "/profile")
                self.assertIn("-no-remote", cmd)

    def test_timeout(self):
        with self.assertRaises(TimeoutError):
            bench["command"](
                [sys.executable, "-c", "import time; time.sleep(10)"],
                time.monotonic() + 0.1,
            )

    def test_compare_cli(self):
        import os

        with tempfile.TemporaryDirectory() as tmp:
            executable = Path(tmp, "scene")
            executable.write_text("""#!/bin/sh
echo "BENCH_FRAMEBUFFER=1280x720"
echo "[cube] duration=3.0: FPS: 100 FrameTime: 10.0 ms"
""")
            executable.chmod(0o755)
            env = dict(
                os.environ,
                BENCH_MAC_VKMARK=str(executable),
                BENCH_HL_VKMARK=str(executable),
                BENCH_HL_EXEC="",
            )
            cmd = [
                sys.executable,
                ROOT / "run-bench.py",
                "compare",
                "--pair",
                "vk-linux",
                "--test",
                "vkmark-cube",
            ]
            output = subprocess.check_output(cmd, text=True, env=env)
            self.assertIn("+0.0000%  PASS", output)
            mismatch = subprocess.run(
                cmd + ["--width", "640"], text=True, env=env, capture_output=True
            )
            self.assertEqual(mismatch.returncode, 1)
            self.assertIn("RESOLUTION_MISMATCH", mismatch.stdout)

    def test_vulkan(self):
        binary = ROOT / "vk_microbench"
        if not binary.exists():
            self.skipTest("build host binary first")
        self.assertEqual(
            subprocess.check_output([binary, "--list"], text=True).splitlines(),
            list(bench["VK"]),
        )
        self.assertEqual(
            json.loads(subprocess.check_output([binary, "--self-check"]))["samples"], 2
        )


if __name__ == "__main__":
    unittest.main()
