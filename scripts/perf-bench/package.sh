#!/bin/sh
set -eu
cd "$(dirname "$0")"
tar -czf perf-bench-runner.tar.gz README.md run-bench.py browser_bench_server.py web/bench.html \
    vk_microbench-mac vk_microbench-linux vk_microbench-android android-apk/wc-perf-bench.apk
