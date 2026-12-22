# 42GUARD Android companion

This Android companion provides **DNS-based domain blocking** for traffic from apps on the phone. Minimum supported Android version is Android 8 (API 26).

## Build
Open the `android/` folder in Android Studio, or run:

```sh
cd android
gradle assembleDebug
```

GitHub Actions also builds a debug APK and publishes it as the `42GUARD-android-debug` workflow artifact.

## Enable
Install the APK, open 42GUARD, tap **Enable protection**, and approve Android's VPN permission prompt. Android displays its VPN key icon while the service is active. Tap **Stop protection** to disconnect.

## Scope and limitations
- The VPN routes DNS lookups to a local DNS handler, which forwards allowed requests to Cloudflare DNS (1.1.1.1).
- It downloads the public StevenBlack hosts blocklist at startup and blocks matching domains with NXDOMAIN responses.
- This is domain-level DNS filtering, not full URL/page scanning. It cannot see URL paths, page contents, passwords, or encrypted HTTPS content.
- Apps using their own DNS-over-HTTPS/ DNS-over-TLS, hard-coded IP addresses, or non-DNS transports may bypass this DNS filter. IPv6 and TCP DNS are not inspected in this first build.
- The public blocklist can include false positives and may block advertising/tracking domains. A later release should add user allowlisting, scheduled feed refresh, local threat history, and richer threat intelligence.
- The current app is an initial engineering build, not a certified security product. Test before relying on it for protection.

No existing 42GUARD web service, database, or account data is modified by this Android project.
