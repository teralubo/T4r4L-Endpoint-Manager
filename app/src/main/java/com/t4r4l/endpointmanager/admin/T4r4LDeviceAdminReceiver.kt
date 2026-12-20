package com.t4r4l.endpointmanager.admin

import android.app.admin.DevicePolicyManager
import android.app.admin.DeviceAdminReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.PersistableBundle
import android.util.Log

class T4r4LDeviceAdminReceiver : DeviceAdminReceiver() {
    override fun onProfileProvisioningComplete(context: Context, intent: Intent) {
        super.onProfileProvisioningComplete(context, intent)
        if (Build.VERSION.SDK_INT < 24) return
        runCatching {
            @Suppress("DEPRECATION")
            val extras = intent.getParcelableExtra<PersistableBundle>(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE)
                ?: return
            val affiliation = extras.getString("tsm_affiliation_id") ?: return
            require(affiliation.matches(Regex("TSM-[A-Za-z0-9-]{1,80}")))
            val manager = context.getSystemService(DevicePolicyManager::class.java)
            manager.setAffiliationIds(ComponentName(context, T4r4LDeviceAdminReceiver::class.java), setOf(affiliation))
        }.onFailure { Log.e("T4r4LEndpoint", "Secondary user affiliation setup failed: ${it.javaClass.simpleName}") }
    }
}
