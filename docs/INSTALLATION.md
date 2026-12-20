# INSTALLATION

Install JDK 17, Android SDK 37 and Build Tools 37.0.0. Run gradlew.bat :app:assembleDebug. For an in-place update, match the installed signing certificate and use adb install -r -t for a debug APK.

See [Protocol](PROTOCOL.md) and [Security](SECURITY.md).

For a clean public installation use adb install T4r4L-Endpoint-Manager-1.0.0.apk after comparing its SHA-256 with the published checksum. A private installation signed with a different certificate cannot be upgraded in place with the public APK.
