# vakhta Android app

`vakhta` is the native Android client for `vakhta.johnrinehart.dev` (`vakhta-relay`).

## Features

- Saved local knock profiles with server URL configuration (defaults to `https://vakhta.johnrinehart.dev`).
- Ephemeral shell access requests with lifetime selection, session scope, optional doorbell code, and privilege presets.
- Live approval waiting screen with SAS code display, countdown timer, copyable `vakhta tab-requests approve` command, and Server-Sent Events streaming.
- Native Canvas VT100/ANSI terminal emulator with alternate screen (`?1049h/l`), scrollback fling, SGR 16/256/truecolor colors, synchronized output (`?2026h/l`), bracketed paste, pinch-to-zoom, and automatic PTY resize.
- Mobile terminal shortcut bar (`ESC`, `TAB`, sticky `CTRL`/`ALT`, arrows, `^C`, `^D`, `^L`, `^]`, `HOME`, `END`, `PGUP`, `PGDN`, `PASTE`, `A-`, `A+`) with a top drag-pill handle: tap the pill or swipe up/down on the bar to toggle between single-row horizontal scroll and a stacked 3-row grid.
- Background foreground-service notification that keeps pending approvals and active shells alive during app switches.
- Deep-link support for `https://vakhta.johnrinehart.dev/?session=<id>` and `vakhta://?session=<id>`.

## Build, test, and install

Build the unsigned APK with Nix (`x86_64-linux`):

```console
nix build --builders '' .#vakhta-android
```

Run the pure-Kotlin JVM core test suite:

```console
nix build --builders '' .#checks.x86_64-linux.vakhta-android-tests
```

Sign the APK with a release keystore (`~/.local/share/vakhta/release.p12`) or the local Android debug keystore:

```console
nix run --builders '' .#vakhta-android-sign -- ./result/vakhta-unsigned.apk ./vakhta.apk
```

Sign and install directly onto a connected device over `adb`:

```console
nix run --builders '' .#vakhta-android-install
```

## Layout

- `android/core/src`: Platform-independent JSON, tabnet protocol, SSE parser, RFC 6455 WebSocket client, UDP relay framing, VT100 terminal engine, and key encoder.
- `android/core/test`: JVM test suite covering all core modules and a loopback WebSocket roundtrip.
- `android/app/src`: Android UI, Canvas terminal view, extra-keys bar, session controller, foreground service, and profile storage.
- `android/app/res`: Adaptive launcher icon (`ic_launcher`), monochrome themed icon, in-app vector logo (`ic_vakhta_logo`), dark palette, and drawable styles.
