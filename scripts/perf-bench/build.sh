#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror vk_microbench.c -o "${1:-vk_microbench}" -ldl
