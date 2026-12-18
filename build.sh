#!/bin/sh
set -eu
python -m ziglang cc -target x86_64-windows-gnu -Os -s -Wall -Wextra -Wl,--subsystem,windows aircheck.c -o AirCheck.exe -luser32 -lgdi32 -lcomdlg32 -liphlpapi -lws2_32 -lwinhttp -lwlanapi -lole32
