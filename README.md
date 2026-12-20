# T4r4L Endpoint Manager

Android Device Owner management for Android 6 (API 23) and later. Individual policies depend on API level, hardware, management role and OEM support.

Build with JDK 17, Android SDK 37 and Build Tools 37.0.0 using `gradlew.bat :app:assembleDebug` on Windows. The debug APK requires `adb install -r -t app/build/outputs/apk/debug/app-debug.apk`. Android requires the same signing certificate for an in-place update.

For a clean public installation, download the signed `T4r4L-Endpoint-Manager-1.0.0.apk` from [GitHub Releases](https://github.com/teralubo/T4r4L-Endpoint-Manager/releases/latest), verify its published SHA-256 checksum, then run `adb install T4r4L-Endpoint-Manager-1.0.0.apk`. Do not use the release APK to update an installation signed by a different private key.

On a dedicated, eligible device, provision the owner with:

    adb shell dpm set-device-owner com.t4r4l.endpointmanager/.admin.T4r4LDeviceAdminReceiver

Standalone mode provides status, inventory export and a local screenshot policy. To manage centrally, enroll with an HTTPS address, a verified server root CA and a short-lived token.

The device keeps its enrollment key in Android Keystore. Enrollment uses proof of possession, subsequent requests use mTLS, and policy commands are signed, time limited and checked against a local replay journal.

- [Protocol](docs/PROTOCOL.md)
- [Android API coverage and test status](docs/ANDROID_API_MATRIX.md)
- [Threat model](docs/SECURITY.md)
- [TSM](https://github.com/teralubo/TSM)

Licensed under the [Apache License 2.0](LICENSE).
