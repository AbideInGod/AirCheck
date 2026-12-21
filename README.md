# AirCheck 1.0

A portable Wi-Fi troubleshooting app for Windows 10 (1607 or newer) and Windows 11, x64.

## Screenshots

<p align="center">
  <img width="48%" alt="AirCheck main interface" src="https://github.com/user-attachments/assets/5ed2a4b6-7217-46cf-ba60-812dbdc3acd1" />
  <img width="48%" alt="AirCheck diagnostic results" src="https://github.com/user-attachments/assets/d50480e0-d7eb-4c76-b7d1-a8e34bdf6482" />
</p>

<p align="center">
  Main interface and completed network diagnostics.
</p>

## First run

Extract the ZIP and open AirCheck.exe as a standard user. Choose **Run checks**. Read the summary, then choose **Save report** to write a text file if you want one. Tab and Space operate the buttons. To remove the app, delete the extracted folder. No installer, service, administrator privileges or settings changes are required.

This build is unsigned. Windows may warn or block it. Keep security controls enabled. On a managed computer, ask IT to review the included source before use.

## What the results mean

- **Wi-Fi adapter** looks for an active Windows 802.11 interface. With multiple adapters it prefers the one matching the IPv4 route to 1.1.1.1. This route lookup sends no packets to that address.
- **Signal quality** uses the Windows WLAN percentage. Below 50% triggers a suggestion to move closer. Some drivers and Windows privacy settings limit access. N/A is fine.
- **IPv4 address** checks for a preferred address and gateway. A self-assigned address can mean the router did not assign one. IPv6-only networks can still work.
- **Router replies** sends four short pings to the Wi-Fi gateway using the Wi-Fi source address. Values below a millisecond may appear as zero. Routers can ignore pings. This small sample cannot measure sustained packet loss or download speed.
- **DNS lookup** asks Windows to resolve example.com. A cached response can succeed while a DNS server is unavailable.
- **Sign-in check** compares the response from http://www.msftconnecttest.com/connecttest.txt with the expected Microsoft text. A redirect or changed page may indicate a captive portal or filter. AirCheck never follows the redirect.
- **Secure web** requests https://example.com/ with normal certificate verification. This tests a single website. A failure does not identify a particular firewall or prove the whole internet is down.

DNS and web checks use system routing, which can include Ethernet or a VPN. The route comparison is a clue, not proof of which interface each request used. Direct web requests do not use a configured HTTP proxy, so proxy-only networks may report failures. Windows timeouts can take a while offline.

## Privacy

No checks until you click Run checks. The external services see normal request information such as your public IP. No analytics or report uploads. The report includes local time, results, errors and guidance. It omits SSIDs, IP addresses, MAC addresses and computer names. Review reports before sharing.

## Source and verification

The source in this folder builds without third-party runtime libraries. On Linux with Python and Zig 0.14.1 installed via pip, run:

    python -m pip install ziglang==0.14.1
    sh build.sh
    gcc -Wall -Wextra -Werror test.c -o test && ./test

The 13 tests cover the summary decision logic. The executable was cross-compiled on Linux. Windows UI, physical adapters and live requests still need Windows validation. For a smoke test, compare runs when connected and disconnected, verify the saved report matches the display, and try a repeat run.
