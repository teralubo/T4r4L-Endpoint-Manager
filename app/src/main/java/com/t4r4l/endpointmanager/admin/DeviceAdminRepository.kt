package com.t4r4l.endpointmanager.admin

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build

class DeviceAdminRepository(private val context: Context) {
    private val policyManager = context.getSystemService(DevicePolicyManager::class.java)
    private val receiver = ComponentName(context, T4r4LDeviceAdminReceiver::class.java)

    fun readStatus(): AdminStatus {
        val diagnostics = mutableListOf<String>()
        val administrator = runCatching { policyManager.isAdminActive(receiver) }
            .getOrElse {
                diagnostics += "Nie udało się odczytać statusu administratora: ${it.javaClass.simpleName}"
                false
            }
        val deviceOwner = runCatching { policyManager.isDeviceOwnerApp(context.packageName) }
            .getOrElse {
                diagnostics += "Nie udało się odczytać statusu Device Owner: ${it.javaClass.simpleName}"
                false
            }
        val profileOwner = runCatching { policyManager.isProfileOwnerApp(context.packageName) }
            .getOrElse {
                diagnostics += "Nie udało się odczytać statusu Profile Owner: ${it.javaClass.simpleName}"
                false
            }

        val declared = runCatching {
            val activity = context.packageManager.getReceiverInfo(receiver, PackageManager.GET_META_DATA)
            val info = android.content.pm.ResolveInfo().apply { activityInfo = activity }
            val admin = android.app.admin.DeviceAdminInfo(context, info)
            listOf(
                DeviceAdminInfoPolicy(admin, DeviceAdminInfoPolicy.LIMIT_PASSWORD, "limitowanie hasła"),
                DeviceAdminInfoPolicy(admin, DeviceAdminInfoPolicy.WATCH_LOGIN, "monitorowanie nieudanych logowań"),
                DeviceAdminInfoPolicy(admin, DeviceAdminInfoPolicy.RESET_PASSWORD, "reset hasła"),
                DeviceAdminInfoPolicy(admin, DeviceAdminInfoPolicy.FORCE_LOCK, "blokowanie urządzenia"),
                DeviceAdminInfoPolicy(admin, DeviceAdminInfoPolicy.WIPE_DATA, "kasowanie danych"),
                DeviceAdminInfoPolicy(admin, DeviceAdminInfoPolicy.EXPIRE_PASSWORD, "wygasanie hasła"),
                DeviceAdminInfoPolicy(admin, DeviceAdminInfoPolicy.DISABLE_CAMERA, "wyłączanie aparatu"),
                DeviceAdminInfoPolicy(admin, DeviceAdminInfoPolicy.DISABLE_KEYGUARD_FEATURES, "ograniczanie funkcji ekranu blokady"),
            ).filter { it.enabled }.map { it.label }
        }.getOrElse {
            diagnostics += "Nie udało się odczytać deklarowanych polityk: ${it.javaClass.simpleName}"
            emptyList()
        }

        diagnostics += "Android API ${Build.VERSION.SDK_INT}; aplikacja nie żąda uprawnień runtime."
        if (!context.packageManager.hasSystemFeature(PackageManager.FEATURE_DEVICE_ADMIN)) {
            diagnostics += "To urządzenie nie zgłasza funkcji Device Administrator."
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.LOLLIPOP) {
            diagnostics += "System nie obsługuje trybu Device Owner."
        }
        if (!administrator) diagnostics += "Administrator nie jest aktywny; polityki nie są stosowane."
        return AdminStatus(administrator, deviceOwner, profileOwner, declared, diagnostics)
    }

    private data class DeviceAdminInfoPolicy(val enabled: Boolean, val label: String) {
        constructor(info: android.app.admin.DeviceAdminInfo, policy: Int, label: String) : this(info.usesPolicy(policy), label)

        companion object {
            const val LIMIT_PASSWORD = android.app.admin.DeviceAdminInfo.USES_POLICY_LIMIT_PASSWORD
            const val WATCH_LOGIN = android.app.admin.DeviceAdminInfo.USES_POLICY_WATCH_LOGIN
            const val RESET_PASSWORD = android.app.admin.DeviceAdminInfo.USES_POLICY_RESET_PASSWORD
            const val FORCE_LOCK = android.app.admin.DeviceAdminInfo.USES_POLICY_FORCE_LOCK
            const val WIPE_DATA = android.app.admin.DeviceAdminInfo.USES_POLICY_WIPE_DATA
            const val EXPIRE_PASSWORD = android.app.admin.DeviceAdminInfo.USES_POLICY_EXPIRE_PASSWORD
            const val DISABLE_CAMERA = android.app.admin.DeviceAdminInfo.USES_POLICY_DISABLE_CAMERA
            const val DISABLE_KEYGUARD_FEATURES = android.app.admin.DeviceAdminInfo.USES_POLICY_DISABLE_KEYGUARD_FEATURES
        }
    }
}
