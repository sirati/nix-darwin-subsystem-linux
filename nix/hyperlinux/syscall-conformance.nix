# Unmodified upstream Linux kernel syscall conformance suites:
#   1. Linux Test Project (LTP 20260930) testcases/kernel/syscalls/
#   2. Upstream libc-test (63e36e9) functional + regression POSIX/Linux syscall tests
# Both are cross-built for aarch64-linux on Linux and wrapped in a bounded
# headless Darwin runner targeting Hyper Linux (hl).
{ pkgs, guest, guestApps, native, hl }:
let
  lib = pkgs.lib;

  ltpVersion = "20260930";
  ltpSrc = pkgs.fetchurl {
    url = "https://github.com/linux-test-project/ltp/releases/download/${ltpVersion}/ltp-full-${ltpVersion}.tar.xz";
    hash = "sha256-uYN0gRNPpuq86RwvulfZZpX4E2BGj4PhHmmCWErU0p0=";
  };

  # Strictly unmodified upstream LTP C syscall tests cross-compiled for aarch64-linux.
  ltpSyscalls = guest.stdenv.mkDerivation {
    pname = "ltp-syscalls";
    version = ltpVersion;
    src = ltpSrc;

    nativeBuildInputs = [
      pkgs.pkg-config
      pkgs.bison
      pkgs.flex
      pkgs.gnumake
      pkgs.perl
    ];

    # LTP tests intentionally pass invalid pointers, boundary sizes, and
    # edge-case buffers directly to syscalls; disable Nix-injected fortify
    # wrappers so glibc does not abort before reaching the kernel syscall.
    hardeningDisable = [ "fortify" "fortify3" "format" ];

    dontPatchShebangs = true;
    stripDebugList = [ "testcases/bin" ];

    configureFlags = [
      "--without-numa"
      "--without-tirpc"
      "--without-python"
      "--without-perl"
      "--without-expect"
      "--without-open-posix-testsuite"
      "--without-realtime-testsuite"
      "HOSTCC=${pkgs.stdenv.cc}/bin/cc"
    ];

    buildPhase = ''
      runHook preBuild
      make -j"$NIX_BUILD_CORES" HOSTCC=${pkgs.stdenv.cc}/bin/cc include-all lib-all libs-all
      make -j"$NIX_BUILD_CORES" HOSTCC=${pkgs.stdenv.cc}/bin/cc -C testcases/kernel/lib all
      make -j"$NIX_BUILD_CORES" HOSTCC=${pkgs.stdenv.cc}/bin/cc -C testcases/kernel/syscalls all
      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall
      mkdir -p "$out/testcases/bin" "$out/runtest"
      make -C testcases/kernel/syscalls install
      cp runtest/syscalls "$out/runtest/syscalls"
      cp VERSION "$out/VERSION"
      runHook postInstall
    '';
  };

  libcTestRev = "63e36e934e8f2bedf645303a90b64098e2af6c8f";
  libcTestShort = "63e36e9";
  libcTestSrc = pkgs.fetchurl {
    url = "https://repo.or.cz/libc-test.git/snapshot/${libcTestRev}.tar.gz";
    hash = "sha256-FhjfwmYY+cqabiEEBOKCzNT6T+RZg0S62lwq1AZDqqg=";
  };

  # Strictly unmodified upstream libc-test (musl POSIX/Linux conformance suite),
  # cross-built as dynamic aarch64-linux ELF binaries for functional & regression.
  libcTest = guest.stdenv.mkDerivation {
    pname = "libc-test";
    version = libcTestShort;
    src = libcTestSrc;

    nativeBuildInputs = [ pkgs.gnumake ];
    buildInputs = [ guest.libxcrypt ];
    hardeningDisable = [ "fortify" "fortify3" "format" ];
    dontPatchShebangs = true;
    stripDebugList = [ "src/functional" "src/regression" ];

    configurePhase = ''
      runHook preConfigure
      cat > config.mak <<'EOF'
CFLAGS += -pipe -std=c99 -D_POSIX_C_SOURCE=200809L -D_FILE_OFFSET_BITS=64
CFLAGS += -Wall -Wno-unused-function -Wno-missing-braces -Wno-unused -Wno-overflow
CFLAGS += -Wno-unknown-pragmas -fno-builtin -frounding-math
CFLAGS += -Wno-error=implicit-function-declaration -Wno-error=implicit-int -Wno-error=incompatible-pointer-types
LDLIBS += -lpthread -lm -lrt -lcrypt -ldl -lresolv -lutil
functional.BINS_TEMPL := bin.exe
regression.BINS_TEMPL := bin.exe
EOF
      runHook postConfigure
    '';

    buildPhase = ''
      runHook preBuild
      make -j"$NIX_BUILD_CORES" \
        CC="$CC" AR="$AR" RANLIB="$RANLIB" \
        src/common/libtest.a
      # Build all dynamic functional and regression test executables + DSOs
      # without invoking target binaries on the build host.
      targets=()
      for f in src/functional/*.c src/regression/*.c; do
        base="''${f%.c}"
        case "$base" in
          *_dso) targets+=("$base.so") ;;
          *) targets+=("$base.exe") ;;
        esac
      done
      make -k -j"$NIX_BUILD_CORES" \
        CC="$CC" AR="$AR" RANLIB="$RANLIB" \
        "''${targets[@]}" || true
      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall
      mkdir -p "$out/src/functional" "$out/src/regression"
      for d in functional regression; do
        for f in "src/$d"/*.exe "src/$d"/*.so; do
          [ -e "$f" ] || continue
          cp -p "$f" "$out/src/$d/"
        done
      done
      printf '%s\n' "${libcTestRev}" > "$out/VERSION"
      runHook postInstall
    '';
  };

  closure = pkgs.closureInfo {
    rootPaths = [
      ltpSyscalls
      libcTest
      guest.glibc
      guest.libxcrypt
      guest.stdenv.cc.cc.lib
      guestApps.bashNonInteractive
      guestApps.coreutils
      guestApps.iana-etc
    ];
  };

  # Minimal rooted Linux sysroot for headless syscall testing under hl.
  syscallSysroot = pkgs.runCommand "darwin-subsystem-linux-syscall-sysroot" { } ''
    mkdir -p "$out/lib" "$out/lib64" "$out/bin" "$out/usr/bin" \
      "$out/etc" "$out/tmp" "$out/var/tmp" "$out/dev/shm" "$out/home/user" \
      "$out/proc" "$out/sys" "$out/run"

    # Keep the full ARM64 Linux ELF closure referenced in the derivation.
    cp ${closure}/store-paths "$out/store-paths"

    ln -s ${guest.glibc}/lib/ld-linux-aarch64.so.1 "$out/lib/ld-linux-aarch64.so.1"
    ln -s ${guest.glibc}/lib/ld-linux-aarch64.so.1 "$out/lib64/ld-linux-aarch64.so.1"

    ln -s ${guestApps.bashNonInteractive}/bin/bash "$out/bin/sh"
    ln -s ${guestApps.bashNonInteractive}/bin/bash "$out/bin/bash"
    for tool in true false echo cat ls sleep dd chmod mkdir ln rm mv cp pwd env id touch; do
      if [ -e "${guestApps.coreutils}/bin/$tool" ]; then
        ln -s "${guestApps.coreutils}/bin/$tool" "$out/bin/$tool"
      fi
    done
    ln -s ${guestApps.coreutils}/bin/env "$out/usr/bin/env"
    ln -s ${guestApps.coreutils}/bin/true "$out/usr/bin/true"
    ln -s ${guestApps.coreutils}/bin/false "$out/usr/bin/false"

    cat > "$out/etc/hosts" <<'EOF'
127.0.0.1 localhost
::1 localhost
EOF
    cat > "$out/etc/nsswitch.conf" <<'EOF'
passwd: files
group: files
hosts: files
EOF
    ln -s ${guestApps.iana-etc}/etc/services "$out/etc/services"
    ln -s ${guestApps.iana-etc}/etc/protocols "$out/etc/protocols"
    touch "$out/etc/passwd" "$out/etc/group"
  '';

  runnerScript = pkgs.writeTextFile {
    name = "darwin-subsystem-linux-syscall-test";
    executable = true;
    destination = "/bin/darwin-subsystem-linux-syscall-test";
    text = ''
      #!${native.python3Minimal}/bin/python3
      import argparse
      import atexit
      import concurrent.futures
      import grp
      import json
      import os
      import pwd
      import re
      import shlex
      import shutil
      import signal
      import subprocess
      import sys
      import tempfile
      import time
      from collections import defaultdict
      from pathlib import Path

      HL_BIN = "${hl}/bin/hl"
      NATIVE_BASH = "${native.bashNonInteractive}/bin/bash"
      SYSROOT = "${syscallSysroot}"
      LTP_ROOT = "${ltpSyscalls}"
      LTP_BIN_DIR = "${ltpSyscalls}/testcases/bin"
      LTP_RUNTEST = "${ltpSyscalls}/runtest/syscalls"
      LTP_VERSION = "${ltpVersion}"
      LIBC_TEST_ROOT = "${libcTest}"
      LIBC_TEST_VERSION = "${libcTestShort}"
      GUEST_PATH = "${ltpSyscalls}/testcases/bin:${guestApps.coreutils}/bin:${guestApps.bashNonInteractive}/bin:/bin:/usr/bin"

      SESSION_DIR = None


      def reap_orphaned_test_procs():
          my_pid = os.getpid()
          try:
              out = subprocess.check_output(
                  ["/bin/ps", "-Ao", "pid=,command="],
                  stderr=subprocess.DEVNULL,
                  timeout=3,
              ).decode("utf-8", errors="replace")
          except Exception:
              return
          for line in out.splitlines():
              parts = line.strip().split(None, 1)
              if len(parts) != 2:
                  continue
              try:
                  pid = int(parts[0])
              except ValueError:
                  continue
              if pid == my_pid or pid <= 1:
                  continue
              cmd = parts[1]
              if LTP_BIN_DIR in cmd or LIBC_TEST_ROOT in cmd:
                  try:
                      os.kill(pid, signal.SIGKILL)
                  except (ProcessLookupError, PermissionError):
                      pass


      def cleanup_session():
          global SESSION_DIR
          reap_orphaned_test_procs()
          if SESSION_DIR and os.path.exists(SESSION_DIR):
              shutil.rmtree(SESSION_DIR, ignore_errors=True)
              SESSION_DIR = None


      atexit.register(cleanup_session)


      def handle_signal(signum, _frame):
          cleanup_session()
          sys.exit(128 + signum)


      signal.signal(signal.SIGINT, handle_signal)
      signal.signal(signal.SIGTERM, handle_signal)


      def load_ltp_tests():
          tests = []
          with open(LTP_RUNTEST, "r", encoding="utf-8", errors="replace") as f:
              for raw in f:
                  line = raw.strip()
                  if not line or line.startswith("#"):
                      continue
                  parts = shlex.split(line)
                  if len(parts) < 2:
                      continue
                  test_name = parts[0]
                  cmd_name = parts[1]
                  cmd_args = parts[2:]
                  bin_path = os.path.join(LTP_BIN_DIR, cmd_name)
                  if os.path.isfile(bin_path) and os.access(bin_path, os.X_OK):
                      tests.append(("ltp", test_name, cmd_name, bin_path, cmd_args, "/tmp"))
          return tests


      def load_libc_tests():
          tests = []
          for cat in ("functional", "regression"):
              cdir = os.path.join(LIBC_TEST_ROOT, "src", cat)
              if not os.path.isdir(cdir):
                  continue
              for fn in sorted(os.listdir(cdir)):
                  if not fn.endswith(".exe"):
                      continue
                  bin_path = os.path.join(cdir, fn)
                  if os.path.isfile(bin_path) and os.access(bin_path, os.X_OK):
                      stem = fn[:-4]
                      test_name = f"{cat}/{stem}"
                      # libc-test dlopen/tls tests look for sibling src/<cat>/*.so relative to cwd
                      tests.append(("libc-test", test_name, stem, bin_path, [], LIBC_TEST_ROOT))
          return tests


      def syscall_family(suite, test_name):
          if suite == "libc-test":
              cat, stem = test_name.split("/", 1)
              head = re.split(r"[_-]", stem)[0]
              return f"libc:{head}"
          name = re.sub(r"(_16|_64|_32)$", "", test_name)
          name = re.sub(r"(_?\d+)(_\d+)?$", "", name)
          return name or test_name


      def extract_first_diagnostic(output, status):
          lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
          if status in ("TFAIL", "TBROK", "TWARN"):
              tag = status + ":"
              for ln in lines:
                  if tag in ln or f" {status} " in ln:
                      return ln[:220]
              for ln in lines:
                  if "TFAIL" in ln or "TBROK" in ln or "TWARN" in ln:
                      return ln[:220]
          elif status == "TCONF":
              for ln in lines:
                  if "TCONF" in ln:
                      return ln[:220]
          elif status in ("TIMEOUT", "CRASH"):
              for ln in reversed(lines):
                  if ln:
                      return ln[:220]
          for ln in lines:
              if not ln.startswith("tst_test.c:") and not ln.startswith("tst_buffers.c:"):
                  return ln[:220]
          return lines[0][:220] if lines else ""


      def classify_result(suite, returncode, timed_out, output, elapsed, timeout_secs):
          if timed_out or returncode == 124:
              return "TIMEOUT"
          if returncode in (137, 142, 143, -9, -14, -15) and (
              elapsed >= max(0.5, timeout_secs - 0.5)
              or "timeout" in output.lower()
              or "timed out" in output.lower()
          ):
              return "TIMEOUT"
          if returncode < 0 or returncode > 128:
              return "CRASH"
          if suite == "libc-test":
              if returncode == 0:
                  return "TPASS"
              return "TFAIL"
          # LTP return code bitmask:
          #   0 = TPASS, 1 = TFAIL, 2 = TBROK, 4 = TWARN, 32 = TCONF
          if returncode == 0:
              return "TPASS"
          if returncode == 32:
              return "TCONF"
          if returncode & 1:
              return "TFAIL"
          if returncode & 2:
              return "TBROK"
          if returncode & 4:
              return "TWARN"
          if returncode & 32:
              return "TCONF"
          return "CRASH"


      def run_one(test_tuple, etc_dir, timeout_secs, session_dir, sequential=True):
          suite, test_name, cmd_name, bin_path, cmd_args, guest_cwd = test_tuple
          safe_tag = re.sub(r"[^A-Za-z0-9._-]", "_", test_name)[:24]
          tdir = tempfile.mkdtemp(prefix=f"t-{safe_tag}-", dir=session_dir)
          t0 = time.monotonic()
          proc = None
          timed_out = False
          output = ""
          rc = -1
          try:
              os.makedirs(os.path.join(tdir, "tmp"), exist_ok=True)
              os.makedirs(os.path.join(tdir, "home"), exist_ok=True)
              os.makedirs(os.path.join(tdir, "shm"), exist_ok=True)
              # Launch hl inside a sacrificial intermediate shell in its own session
              # so guest tests that signal getppid() or -getpgrp() cannot kill the
              # runner or parent SSH session in uncontained mode.
              hl_cmd = [
                  HL_BIN,
                  "--timeout", str(timeout_secs),
                  "--audio-backend", "null",
                  "--fs-mode=rooted",
                  "--isolated",
                  "--sysroot", SYSROOT,
                  "--guest-home", "/home/user",
                  "--guest-cwd", guest_cwd,
                  "--bind", f"{tdir}/home:/home/user",
                  "--bind", f"{tdir}/tmp:/tmp",
                  "--bind", f"{tdir}/shm:/dev/shm",
                  "--bind", f"{etc_dir}/passwd:/etc/passwd:ro",
                  "--bind", f"{etc_dir}/group:/etc/group:ro",
                  "--bind", "/nix/store:/nix/store:ro",
                  bin_path,
                  *cmd_args,
              ]
              cmd = [NATIVE_BASH, "-c", '"$@"; exit $?', "_", *hl_cmd]
              user_name = pwd.getpwuid(os.getuid()).pw_name
              env = {
                  "PATH": GUEST_PATH,
                  "LTPROOT": LTP_ROOT,
                  "TMPDIR": "/tmp",
                  "HOME": "/home/user",
                  "USER": user_name,
                  "LOGNAME": user_name,
                  "LTP_COLORIZE_OUTPUT": "0",
                  "LTP_TIMEOUT_MUL": "1",
              }
              proc = subprocess.Popen(
                  cmd,
                  stdin=subprocess.DEVNULL,
                  stdout=subprocess.PIPE,
                  stderr=subprocess.STDOUT,
                  env=env,
                  start_new_session=True,
              )
              try:
                  raw_out, _ = proc.communicate(timeout=timeout_secs + 3)
                  rc = proc.returncode
                  output = raw_out.decode("utf-8", errors="replace")
              except subprocess.TimeoutExpired:
                  timed_out = True
                  try:
                      os.killpg(proc.pid, signal.SIGKILL)
                  except (ProcessLookupError, PermissionError):
                      pass
                  try:
                      raw_out, _ = proc.communicate(timeout=2)
                      output = raw_out.decode("utf-8", errors="replace")
                  except Exception:
                      output = ""
                  rc = 124
          finally:
              if proc is not None:
                  try:
                      os.killpg(proc.pid, signal.SIGKILL)
                  except (ProcessLookupError, PermissionError):
                      pass
                  if proc.poll() is None:
                      try:
                          proc.wait(timeout=2)
                      except Exception:
                          pass
              if sequential and timed_out:
                  reap_orphaned_test_procs()
              shutil.rmtree(tdir, ignore_errors=True)

          elapsed = round(time.monotonic() - t0, 3)
          status = classify_result(suite, rc, timed_out, output, elapsed, timeout_secs)
          detail = extract_first_diagnostic(output, status)
          return {
              "suite": suite,
              "name": test_name,
              "binary": cmd_name,
              "args": cmd_args,
              "family": syscall_family(suite, test_name),
              "status": status,
              "exit_code": rc,
              "elapsed_secs": elapsed,
              "detail": detail,
          }


      def main():
          global SESSION_DIR
          parser = argparse.ArgumentParser(
              description="Bounded headless upstream Linux syscall conformance runner for Hyper Linux (hl)."
          )
          parser.add_argument(
              "--suite",
              choices=["ltp", "libc-test", "all"],
              default="ltp",
              help="Upstream test suite to run (default: ltp)",
          )
          parser.add_argument("--filter", default=None, help="Regex filter on test name or binary name")
          parser.add_argument("--exclude", default=None, help="Regex exclude filter on test name or binary name")
          parser.add_argument("--limit", type=int, default=None, help="Maximum number of tests to run")
          parser.add_argument("--jobs", type=int, default=1, help="Concurrent test jobs (default: 1, strictly sequential)")
          parser.add_argument("--timeout", type=int, default=5, help="Per-test timeout in seconds (default: 5)")
          parser.add_argument("--json", dest="json_path", default=None, help="Write detailed JSON report to path")
          parser.add_argument("--list", action="store_true", help="List matching tests and exit")
          parser.add_argument("--verbose", action="store_true", help="Print each test result as it completes")
          args = parser.parse_args()

          tests = []
          if args.suite in ("ltp", "all"):
              tests.extend(load_ltp_tests())
          if args.suite in ("libc-test", "all"):
              tests.extend(load_libc_tests())

          if args.filter:
              rx = re.compile(args.filter)
              tests = [t for t in tests if rx.search(t[1]) or rx.search(t[2])]
          if args.exclude:
              ex = re.compile(args.exclude)
              tests = [t for t in tests if not (ex.search(t[1]) or ex.search(t[2]))]
          if args.limit is not None:
              tests = tests[: max(0, args.limit)]

          if args.list:
              for t in tests:
                  print(f"{t[0]}\t{t[1]}\t{t[2]} {' '.join(t[4])}".rstrip())
              print(f"# total: {len(tests)}", file=sys.stderr)
              return 0

          if not tests:
              print("No matching syscall tests found.", file=sys.stderr)
              return 2

          SESSION_DIR = tempfile.mkdtemp(prefix="hl-ltp-suite-")
          etc_dir = os.path.join(SESSION_DIR, "etc")
          os.makedirs(etc_dir, exist_ok=True)
          uid = os.getuid()
          gid = os.getgid()
          user = pwd.getpwuid(uid).pw_name
          try:
              group = grp.getgrgid(gid).gr_name
          except KeyError:
              group = "staff"

          with open(os.path.join(etc_dir, "passwd"), "w", encoding="utf-8") as f:
              f.write(
                  f"root:x:0:0:root:/root:/bin/sh\n"
                  f"daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
                  f"bin:x:2:2:bin:/bin:/bin/sh\n"
                  f"{user}:x:{uid}:{gid}:{user}:/home/user:/bin/bash\n"
                  f"nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
              )
          with open(os.path.join(etc_dir, "group"), "w", encoding="utf-8") as f:
              f.write(
                  f"root:x:0:\n"
                  f"daemon:x:1:\n"
                  f"bin:x:2:\n"
                  f"{group}:x:{gid}:{user}\n"
                  f"nogroup:x:65534:\n"
              )

          jobs = max(1, args.jobs)
          suite_label = (
              f"LTP {LTP_VERSION}" if args.suite == "ltp"
              else f"libc-test {LIBC_TEST_VERSION}" if args.suite == "libc-test"
              else f"LTP {LTP_VERSION} + libc-test {LIBC_TEST_VERSION}"
          )
          print(
              f"Running {len(tests)} upstream {suite_label} tests "
              f"(jobs={jobs}, timeout={args.timeout}s)..."
          )
          sys.stdout.flush()

          t_start = time.monotonic()
          results = []
          done_cnt = 0

          def on_result(res):
              nonlocal done_cnt
              done_cnt += 1
              results.append(res)
              if args.verbose:
                  print(f"  [{res['status']:7s}] {res['name']} ({res['elapsed_secs']:.2f}s) {res['detail']}")
                  sys.stdout.flush()
              elif done_cnt % 50 == 0 or done_cnt == len(tests):
                  p = sum(1 for r in results if r["status"] == "TPASS")
                  f_cnt = sum(1 for r in results if r["status"] == "TFAIL")
                  c_cnt = sum(1 for r in results if r["status"] == "TCONF")
                  b_cnt = sum(1 for r in results if r["status"] == "TBROK")
                  print(
                      f"  progress: {done_cnt}/{len(tests)} "
                      f"(TPASS={p} TFAIL={f_cnt} TCONF={c_cnt} TBROK={b_cnt}, {time.monotonic() - t_start:.1f}s)"
                  )
                  sys.stdout.flush()

          if jobs == 1:
              for t in tests:
                  on_result(run_one(t, etc_dir, args.timeout, SESSION_DIR, sequential=True))
          else:
              with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
                  future_map = {
                      pool.submit(run_one, t, etc_dir, args.timeout, SESSION_DIR, False): t[1]
                      for t in tests
                  }
                  for fut in concurrent.futures.as_completed(future_map):
                      on_result(fut.result())

          results.sort(key=lambda r: (r["suite"], r["name"]))
          total_secs = round(time.monotonic() - t_start, 2)

          counts = defaultdict(int)
          by_family = defaultdict(lambda: defaultdict(int))
          for r in results:
              counts[r["status"]] += 1
              by_family[r["family"]][r["status"]] += 1

          statuses = ["TPASS", "TFAIL", "TCONF", "TBROK", "TWARN", "TIMEOUT", "CRASH"]
          total = len(results)
          applicable = total - counts["TCONF"]
          pass_rate = (100.0 * counts["TPASS"] / applicable) if applicable > 0 else 0.0

          print()
          print(f"=== {suite_label} Syscall Conformance Summary (hl, {total_secs}s) ===")
          print(f"{'FAMILY':<24s} {'PASS':>5s} {'FAIL':>5s} {'CONF':>5s} {'BROK':>5s} {'WARN':>5s} {'TMO':>5s} {'CRSH':>5s} {'TOT':>5s}")
          print("-" * 74)
          for fam in sorted(by_family.keys()):
              fc = by_family[fam]
              ftot = sum(fc.values())
              print(
                  f"{fam:<24s} {fc['TPASS']:5d} {fc['TFAIL']:5d} {fc['TCONF']:5d} "
                  f"{fc['TBROK']:5d} {fc['TWARN']:5d} {fc['TIMEOUT']:5d} {fc['CRASH']:5d} {ftot:5d}"
              )
          print("-" * 74)
          print(
              f"{'TOTAL':<24s} {counts['TPASS']:5d} {counts['TFAIL']:5d} {counts['TCONF']:5d} "
              f"{counts['TBROK']:5d} {counts['TWARN']:5d} {counts['TIMEOUT']:5d} {counts['CRASH']:5d} {total:5d}"
          )
          print()
          print(
              f"Totals: TPASS={counts['TPASS']} TFAIL={counts['TFAIL']} TCONF={counts['TCONF']} "
              f"TBROK={counts['TBROK']} TWARN={counts['TWARN']} TIMEOUT={counts['TIMEOUT']} CRASH={counts['CRASH']} "
              f"| Applicable (non-TCONF): {applicable} | Pass rate: {counts['TPASS']}/{applicable} ({pass_rate:.1f}%)"
          )

          non_pass = [r for r in results if r["status"] not in ("TPASS", "TCONF")]
          if non_pass:
              print()
              print(f"=== Non-passing tests ({len(non_pass)}) ===")
              for r in non_pass:
                  print(f"  [{r['status']:7s}] {r['name']} (rc={r['exit_code']}, {r['elapsed_secs']:.2f}s): {r['detail']}")

          if args.json_path:
              payload = {
                  "suite": args.suite,
                  "ltp_version": LTP_VERSION,
                  "libc_test_version": LIBC_TEST_VERSION,
                  "elapsed_secs": total_secs,
                  "filter": args.filter,
                  "exclude": args.exclude,
                  "limit": args.limit,
                  "jobs": jobs,
                  "timeout_secs": args.timeout,
                  "totals": {s: counts[s] for s in statuses},
                  "total": total,
                  "applicable": applicable,
                  "pass_rate_pct": round(pass_rate, 2),
                  "by_family": {
                      fam: {s: fc[s] for s in statuses if fc[s] > 0}
                      for fam, fc in sorted(by_family.items())
                  },
                  "results": results,
              }
              out_path = Path(args.json_path)
              out_path.parent.mkdir(parents=True, exist_ok=True)
              out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
              print(f"\nWrote JSON report to {args.json_path}")

          cleanup_session()
          return 0


      if __name__ == "__main__":
          sys.exit(main())
    '';
  };
in {
  inherit ltpSyscalls libcTest syscallSysroot runnerScript;
  package = runnerScript;
}
