# SELinux Switcher

A small, open-source Android utility for inspecting SELinux and requesting a mode change through an **already available root provider**.

## Important limitation

This app does **not** contain or install a kernel exploit and cannot grant itself root. It invokes the conventional `su` interface. A temporary-root implementation that exposes a compatible `su` executable/service to other apps may work; an exploit that grants root only inside its own process will not. No universal Android kernel exploit exists, and kernel-version matching alone does not establish exploit compatibility.

The app never silently installs modules, patches boot images, changes bootloader state, or persists root. SELinux changes are attempted only after the user taps a button and grants the root request.

## Features

- Shows Android release, SDK, device, ABI, kernel release, and GKI/non-GKI *heuristic*.
- Shows current SELinux mode.
- Checks standard `su` locations and the AnonySHU/DFRoot path `/data/adb/df/sbin/su`, when installed and permitted.
- Requests `setenforce 0` or `setenforce 1` and verifies the resulting mode.
- Provides diagnostic output when a provider is unavailable or the kernel refuses the change.

## Kernel coverage

Kernel families (3.18, 4.4, 4.9, 4.14, 4.19, 5.4, 5.10, 5.15, 6.1, 6.6 and later) are **identified for diagnostics only**. This is not a claim that an exploit or kernel module exists for every family. GKI status is reported as a heuristic; vendor kernels and backports make version-only classification unreliable.

The initial target is Samsung Galaxy A04e SM-A042F, Android 14, kernel 4.19.191. Its reported kernel is non-GKI; this app deliberately does not ship an unverified 4.19 exploit.

## Build

GitHub Actions builds a debug APK on pushes and manual dispatch. Download it from the workflow run's **Artifacts** section.

Locally, with JDK 17 and Android SDK platform 35 installed:

```bash
gradle assembleDebug
```

## Safety

Permissive SELinux weakens Android's mandatory access controls and can reduce device security. Use only on a device you own or are authorized to administer. Restore Enforcing when finished. Some production kernels prohibit changing the mode even with root.

## License

Apache-2.0
