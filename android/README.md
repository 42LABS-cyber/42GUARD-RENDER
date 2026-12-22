# 42GUARD Android security companion

42GUARD is being developed as a lightweight Android security companion for Android 8 (API 26) and later.

## Current development features

- Manual installed-app permission review for third-party apps.
- Risk triage for combinations such as SMS plus internet access, microphone plus internet access, app installation requests, and overlays.
- A clear distinction between low-risk, review, and high-priority review findings.
- The dashboard keeps the experimental VPN shield paused while its DNS failure handling is repaired.

## Important scanner limitation

The app-permission scanner is a **triage tool**, not a signature-based antivirus engine. It does not inspect executable code, prove an app is safe, or prove an app is malware. A flagged permission combination should be reviewed in Android Settings before uninstalling an app.

## Planned Bitdefender-style modules

1. Safer web protection and phishing-domain blocking, with fail-open DNS recovery and IPv4/IPv6 validation. A first offline suspicious-link format checker is now in the dashboard; it is not a live reputation service.
2. New-app install monitoring and threat notifications.
3. Scam-link checking for links shared from SMS and messaging apps.
4. Privacy checks, including account-breach lookup through a privacy-preserving provider integration.
5. Optional app lock and anti-theft controls, with explicit permissions and user consent.
6. Security history, scheduled checks, and low-battery background operation.

Some modules require Android permissions, an online threat-intelligence provider, or a secure backend. They will not be represented as active until implemented and tested.

## Build

Open the `android/` folder in Android Studio, or run:

```sh
cd android
gradle testDebugUnitTest
gradle assembleDebug
```

GitHub Actions runs the unit tests before creating the debug APK artifact.

## Safety and scope

- The VPN engine is currently paused in the app UI because the previous build could interrupt internet access.
- Do not rely on this development build as your only security product.
- This project does not modify the existing 42GUARD website, Render service, or Neon database.
- Keep work on `feature/android-network-protection` until the build is tested on a real Android 8 device. No production deployment or merge is performed by this work.
