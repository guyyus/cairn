---
layout: default
title: Cairn
description: Cairn is a local proxy for old Android phones (Android 4.1 to 5.x). Downloads, setup, protocols, profiles, troubleshooting, and building.
---

# Cairn

Cairn is a local proxy app for old Android phones. It supports Android 4.1 up to 5.x.

Cairn starts a proxy on your phone at `127.0.0.1:9334`. Apps on the same phone connect to it, and Cairn sends their traffic through one of two backends:

| Backend | Accepts on `127.0.0.1:9334` | Notes |
|---|---|---|
| WDTT | SOCKS5, SOCKS4/4a, HTTP CONNECT | One multiplexed session |
| Soar | SOCKS5, SOCKS4/4a, HTTP CONNECT | One shared session; UDP not supported |

Only one backend runs at a time, because both use port 9334.

- Android 4.1 to 4.4.x: use the `_4` APK.
- Android 5.0 to 5.x: use the `_5` APK.
- Android 6.0 and newer: not supported. The app shows a notice and closes.

Links: [Download](#download) · [Setup](#getting-started) · [Protocols](#protocols) · [Profiles](#profiles) · [Troubleshooting](#troubleshooting) · [FAQ](#faq) · [Building](#building) · [Source](https://github.com/guyyus/cairn) · [Telegram channel](https://t.me/CairnOfficial)

---

## Download

| File | Android | Notes |
|---|---|---|
| `cairn-0.1.0_4.apk` | 4.1 to 4.4.x | armeabi-v7a |
| `cairn-0.1.0_5.apk` | 5.0 to 5.x | armeabi-v7a and arm64-v8a |

- **Releases:** [github.com/guyyus/cairn/releases](https://github.com/guyyus/cairn/releases)
- **Build artifacts:** the Actions tab of the [GitHub repository](https://github.com/guyyus/cairn/actions), for each build.

Install: download the APK for your Android version, allow installs from your browser or file manager, and open the APK.

## Getting started

1. **Install** the APK for your version (see [Download](#download)).
2. **Get a profile** from the bots under **Settings → Where to get profiles**, or see [Profiles](#profiles).
3. **Import** it: open the Profiles screen and paste the link. The protocol is read from the link's prefix.
4. **Start:** tap Start on the main screen. The status line shows the address when the proxy listens.
5. **Point an app at the proxy:** host `127.0.0.1`, port `9334`, and SOCKS5, SOCKS4/4a, or HTTP (CONNECT).

Apps only reach the proxy while Cairn is running. Stopping Cairn stops it.

## Protocols

### The proxy on 127.0.0.1:9334

| Protocol | WDTT | Soar | Notes |
|---|---|---|---|
| SOCKS5, CONNECT | yes | yes | Domain names, IPv4, and IPv6. Soar accepts no-authentication only. |
| SOCKS4 | yes | yes | CONNECT only. |
| SOCKS4a | yes | yes | Domain names, CONNECT only. |
| HTTP CONNECT | yes | yes | For HTTPS and other tunneled traffic. |
| HTTP plain (`GET http://…`) | Soar only | yes | Soar rewrites the request line to origin form. |
| SOCKS5 UDP ASSOCIATE | no | no | Refused. Anything that needs UDP will not work. |

Prefer **SOCKS5** when the app offers it: domain names go to the proxy, so your phone's DNS is not used. Use **HTTP CONNECT** for apps that only know HTTP proxies.

### WDTT

WDTT takes the proxy port itself, so there is no extra hop. It accepts SOCKS5, SOCKS4/4a, and HTTP CONNECT. Import a WDTT profile, tap Start, and point the app at `127.0.0.1:9334`. The WDTT protocol itself is documented in the core source (`core/wdtt.rs`), not on this page yet.

### Soar

Soar's front reads each connection's destination and opens a stream on one shared Soar session.

```
app → 127.0.0.1:9334 (SOCKS5 / SOCKS4 / HTTP CONNECT)
    → Cairn front
    → Soar stream (one shared session)
    → Soar server → internet
```

- One Soar client is created when you press Start. Every app connection opens a stream on it.
- **UDP is not supported.** Anything that needs UDP fails, including voice calls in Telegram. Browsers and video players that fall back to TCP usually work.
- **Speed is not measured yet.** Soar tunnels through DNS, so throughput depends on the resolvers.

#### Control endpoint 127.0.0.2:9334

While Soar runs, Cairn also listens on `127.0.0.2:9334`, on loopback only. Cairn uses it to send traffic through Soar directly. Apps do not use it.

1. Connect to `127.0.0.2:9334`.
2. Send the destination on one line, as `host:port` followed by a newline.
3. Read the reply line: `OK` means the stream is open, and anything you send now goes to the destination. `ERR <reason>` means it was not opened, and the connection closes.
4. The stream stays open until either side closes it.

The destination line is limited to 512 bytes.

## Profiles

A profile is a config for one backend. Cairn reads the protocol from the link prefix. `soar://` links are Soar profiles.

**Where to get them:** Telegram bots share configs. Open **Settings → Where to get profiles** in the app:

- @rostunnelbot: WDTT and Soar
- @sidylinkbot: WDTT
- @lalune_freedombot: WDTT and Soar

**Importing:** copy the link from the bot, open the Profiles screen, and paste it. If the link is invalid, the app shows the reason.

<div class="note">Profile links carry keys and server details. Do not post them publicly.</div>

A `soar://` link is base64url-encoded JSON with the schema `whitedns.profile`. It holds the server domain and its Ed25519 public key, a resolver list, and a `soarSettings` block. Cairn reads `transport`, `discovery`, `discoveryWant`, and `country`.

## Troubleshooting

**Start fails**
- "Ядро не загрузилось" (core did not load): the native library is missing from the APK. Reinstall the APK for your version.
- "Soar уже запущен" (already running): WDTT or Soar is still running. Stop it first.
- Profile not parsed: the link is incomplete or has extra characters. Paste it again.
- Port 9334 in use: another app is listening there. Close it and start Cairn again.

**Starts, but apps get no traffic**
1. Check the app's proxy settings: host `127.0.0.1`, port `9334`, and a supported type.
2. If the app uses UDP (Telegram calls, for example), it will not work on Soar.
3. Check the Logs screen. Soar and WDTT lines appear there together.
4. Try a browser with HTTP CONNECT first, then a SOCKS5 app.

**Crash messages:** see [Crash reports](#crash-reports). Cairn stays open after a core panic.

## Crash reports

- **Core panic:** Cairn catches it and posts a notification titled "Cairn: ядро упало" (the core crashed) with the message. The app stays open, and you can start again.
- **Java crash:** an uncaught exception posts "Cairn: сбой приложения" (app crashed) before the app closes. The next launch shows the last crash in a dialog.
- **Not caught:** a native crash such as a segmentation fault ends the process with no notification. Report the steps in the Telegram channel.

## FAQ

**Why does it stop working on Android 6?** The core was built for Android 4.1 to 5.x, and on Android 6.0 and newer it cannot open network connections. The app shows a notice.

**Can WDTT and Soar run at the same time?** No. Both use `127.0.0.1:9334`.

**Why don't Telegram calls work on Soar?** Soar does not support UDP, and calls use UDP.

**Does Cairn need root or a VPN permission?** No. Cairn is a local proxy, and apps must be set to use it.

**Where do the APKs come from?** GitHub Actions builds both from the repository. See [Building](#building).

**Who do I contact?** The Telegram channel: [t.me/CairnOfficial](https://t.me/CairnOfficial).

## Building

Cairn has two parts: a Rust core (`core/`) compiled to `libcairn.so`, and an Android app (`android/`) that loads it.

| APK | Android | Core build | NDK |
|---|---|---|---|
| `cairn-0.1.0_4.apk` | 4.1+ (API 16), armeabi-v7a | `./build.sh android4` | r20b (has API 16 compilers) |
| `cairn-0.1.0_5.apk` | 5.0+ (API 21), armeabi-v7a and arm64-v8a | `./build.sh android5` | r25c |

The core uses edition 2024, so you need Rust 1.88 or newer.

```sh
cd core
NDK_OLD=/path/to/ndk-r20b ./build.sh android4   # dist/v4/armeabi-v7a/libcairn.so
NDK=/path/to/ndk-r25c     ./build.sh android5   # dist/v5/…/libcairn.so

# copy into android/app/src/v4/jniLibs or android/app/src/v5/jniLibs, then:
cd ../android
gradle :app:assembleV4Release    # or :app:assembleV5Release
```

The release APKs are signed with `android/keystore/release.jks`. The keystore password comes from the `KSP` environment variable. Do not commit it.

`.github/workflows/release.yml` builds both APKs on every push and pull request. Each one is uploaded as a build artifact, and the `KSP` secret must be set in the repository settings.

<div class="note">The maintainers have not run this build on a device yet. Treat the first CI run as a test.</div>
