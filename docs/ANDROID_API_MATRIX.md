# Endpoint Manager 1.0.0 — Android Device Owner API coverage

Scope audited against the Android 17 / API 37 public SDK stubs and `api-versions.xml` shipped with the local SDK. The app `minSdk` is 23, so the “Minimum API” column is the effective floor in this app: maximum of API 23, the public DPM method introduction, and the capability gate. Requirement for implemented rows: active Device Owner plus active admin; feature-specific and OEM/runtime checks can still reject an operation. The server validates commands and signs them; the Android app records desired/applied/pending/error. Tests marked “Not device-tested” were intentionally not sent to the physical phone.

| Policy | Public API method(s) | Minimum API | Required capability / role | Implementation | Test status | Reason if absent |
|---|---|---:|---|---|---|---|
| `screenCaptureDisabled` | `setScreenCaptureDisabled` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `cameraDisabled` | `setCameraDisabled` | 23 | Active Device Owner/admin + camera hardware feature | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `keyguardDisabled` | `setKeyguardDisabled` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `keyguardDisabledFeatures` | `setKeyguardDisabledFeatures` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `passwordMinimumLength` | `setPasswordMinimumLength` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `passwordMinimumLetters` | `setPasswordMinimumLetters` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `passwordMinimumNumeric` | `setPasswordMinimumNumeric` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `passwordMinimumSymbols` | `setPasswordMinimumSymbols` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `passwordMinimumLowerCase` | `setPasswordMinimumLowerCase` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `passwordMinimumUpperCase` | `setPasswordMinimumUpperCase` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `passwordMinimumNonLetter` | `setPasswordMinimumNonLetter` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `passwordQuality` | `setPasswordQuality` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `passwordHistoryLength` | `setPasswordHistoryLength` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `maximumTimeToLock` | `setMaximumTimeToLock` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `passwordExpirationTimeout` | `setPasswordExpirationTimeout` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `maximumFailedPasswordsForWipe` | `setMaximumFailedPasswordsForWipe` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `requiredStrongAuthTimeout` | `setRequiredStrongAuthTimeout` | 26 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `requiredPasswordComplexity` | `setRequiredPasswordComplexity` | 31 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `commonCriteriaModeEnabled` | `setCommonCriteriaModeEnabled` | 30 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `applicationHidden` | `setApplicationHidden` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `packagesSuspended` | `setPackagesSuspended` | 24 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `uninstallBlocked` | `setUninstallBlocked` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `permissionGrant` | `setPermissionGrantState` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `permissionPolicy` | `setPermissionPolicy` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `defaultSmsApplication` | `setDefaultSmsApplication` | 29 | Active Device Owner/admin + telephony feature | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `accountManagementDisabled` | `setAccountManagementDisabled` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `defaultDialerApplication` | `setDefaultDialerApplication` | 34 | Active Device Owner/admin + telephony feature | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `installExistingPackage` | `installExistingPackage` | 28 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `enableSystemApp` | `enableSystemApp` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `keepUninstalledPackages` | `setKeepUninstalledPackages` | 28 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `applicationRestrictions` | `setApplicationRestrictions` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Server validation unit test; Android compile; no device action | — |
| `clearApplicationUserData` | `clearApplicationUserData` | 28 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `backupServiceEnabled` | `setBackupServiceEnabled` | 26 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `appFunctionsPolicy` | `setAppFunctionsPolicy` | 36 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Server validation unit test; Android compile; no device action | — |
| `nearbyAppStreamingPolicy` | `setNearbyAppStreamingPolicy` | 31 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Server validation unit test; Android compile; no device action | — |
| `nearbyNotificationStreamingPolicy` | `setNearbyNotificationStreamingPolicy` | 31 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Server validation unit test; Android compile; no device action | — |
| `credentialManagerPolicy` | `setCredentialManagerPolicy` | 34 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `lockTaskPackages` | `setLockTaskPackages` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `lockTaskFeatures` | `setLockTaskFeatures` | 28 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `globalProxy` | `setRecommendedGlobalProxy` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `alwaysOnVpn` | `setAlwaysOnVpnPackage` | 24 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `wifiSsidPolicy` | `setWifiSsidPolicy` | 33 | Active Device Owner/admin + Wi-Fi feature | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `bluetoothContactSharingDisabled` | `setBluetoothContactSharingDisabled` | 23 | Active Device Owner/admin; device/OEM gates | Unavailable in Device Owner | Compile-time capability gate | Android exposes this DPM call to Profile Owner only. |
| `preferentialNetworkServiceEnabled` | `setPreferentialNetworkServiceEnabled` | 31 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `locationEnabled` | `setLocationEnabled` | 30 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `minimumRequiredWifiSecurityLevel` | `setMinimumRequiredWifiSecurityLevel` | 33 | Active Device Owner/admin + Wi-Fi feature | Implemented; API + role + runtime gated | Server validation unit test; Android compile; no device action | — |
| `meteredDataDisabledPackages` | `setMeteredDataDisabledPackages` | 28 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `configuredNetworksLockdown` | `setConfiguredNetworksLockdownState` | 30 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `globalPrivateDnsMode` | `setGlobalPrivateDnsModeOpportunistic / setGlobalPrivateDnsModeSpecifiedHost` | 29 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Server validation unit test; Android compile; no device action | — |
| `networkLoggingEnabled` | `setNetworkLoggingEnabled` | 26 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `securityLoggingEnabled` | `setSecurityLoggingEnabled` | 24 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `installCaCertificate` | `installCaCert` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `removeCaCertificate` | `uninstallCaCert` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `uninstallAllUserCaCertificates` | `uninstallAllUserCaCerts` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `keyPairManagement` | `generateKeyPair / removeKeyPair` | 28 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Server validation unit test; Android compile; no device action | — |
| `timeZone` | `setTimeZone` | 28 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `autoTimeEnabled` | `setAutoTimeEnabled` | 30 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `autoTimeZoneEnabled` | `setAutoTimeZoneEnabled` | 30 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `masterVolumeMuted` | `setMasterVolumeMuted` | 28 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `usbDataSignalingEnabled` | `setUsbDataSignalingEnabled` | 31 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `systemSetting` | `setSystemSetting` | 28 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `userRestriction` | `addUserRestriction / clearUserRestriction` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `userControlDisabledPackages` | `setUserControlDisabledPackages` | 30 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `permittedInputMethods` | `setPermittedInputMethods` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `permittedAccessibilityServices` | `setPermittedAccessibilityServices` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `organizationName` | `setOrganizationName` | 24 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `supportMessage` | `setShortSupportMessage` | 24 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `statusBarDisabled` | `setStatusBarDisabled` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `userManagement` | `createAndManageUser / startUserInBackground / stopUser / switchUser / removeUser` | 24 | Active Device Owner/admin + multiple-user support | Implemented; API + role + runtime gated | Server validation unit test; Android compile; no device action | — |
| `logoutEnabled` | `setLogoutEnabled / logoutUser` | 28 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `systemUpdatePolicy` | `setSystemUpdatePolicy` | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Server validation unit test; Android compile; no device action | — |
| `organizationColor` | `setOrganizationColor` | 24 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `deviceOwnerLockScreenInfo` | `setDeviceOwnerLockScreenInfo` | 24 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `longSupportMessage` | `setLongSupportMessage` | 24 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `startUserSessionMessage` | `setStartUserSessionMessage` | 28 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `endUserSessionMessage` | `setEndUserSessionMessage` | 28 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `lockNow` | `lockNow` | 26 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `reboot` | `reboot` | 24 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `contentProtectionPolicy` | `setContentProtectionPolicy` | 35 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |
| `factoryReset` | `wipeData(int)` (the reason overload is API 28+) | 23 | Active Device Owner/admin; device/OEM gates | Implemented; API + role + runtime gated | Build/static + protocol tests; no device action | — |

## Public APIs deliberately outside the command surface

- Cross-profile / cross-user APIs that require Profile Owner rather than Device Owner (including `setCrossProfileWidgetProviders`, API 37), and managed-profile-specific restrictions: not applicable to a Device Owner in the primary user.
- Ownership transfer, clearing Device Owner, provisioning UI, policy callbacks, and deprecated receiver-only actions: lifecycle changes or callback-only flows need a separate signed protocol and operator workflow.
- `resetPassword` and credential-setting APIs: excluded because they require transmitting or coordinating user secrets; no passwords are sent through TSM.
- Arbitrary private-key installation/export, key attestation transfer, bug reports, security/network event-log retrieval, and full app data extraction: omitted to avoid sending credentials, personally sensitive diagnostics, or private key material; generated keys remain non-exportable on-device.
- Carrier, APN, cell-broadcast, package-install-session, and system-update payload APIs: SDK role/permission/OEM/provider requirements exceed an ordinary Device Owner or need separate payload/signing and recovery flows.

Android methods are not considered proven by compilation. The Android policy execution rows above remain runtime-unverified on the physical phone by design; use a test device/emulator and a reviewed policy before validating them.

## Read-state and user-model limits

- The panel reports live state only where a public Android getter is available. For policies without a getter, it shows the last acknowledged applied value separately from the latest observed values.
- Android's public APIs do not expose a reliable per-secondary-user display name or an ephemeral-user query to this Device Owner. The inventory labels secondary users by serial and reports ephemeral as unknown.
- User rename, arbitrary cross-profile management, and deleting the primary user are not exposed. The app only operates on users returned by `DevicePolicyManager.getSecondaryUsers()`; user removal requires the user to be stopped.
- A secondary user created by TSM gets an affiliation ID and a local **Return to primary user** action through the system `logoutUser` API. The control is not offered for managed profiles or when the app is not a Profile Owner in the secondary user.



Local management is a signed Endpoint policy rather than an Android API. It gates the local screenshot control, which uses DevicePolicyManager.setScreenCaptureDisabled (API 23 in this application). A configured server screenshot policy takes precedence.
