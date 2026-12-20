package com.t4r4l.endpointmanager.ui

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.UserManager
import android.provider.Settings
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.net.Uri
import com.t4r4l.endpointmanager.BuildConfig
import com.t4r4l.endpointmanager.management.EndpointClient
import com.t4r4l.endpointmanager.management.EndpointSync
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import android.widget.CheckBox
import android.app.AlertDialog
import com.t4r4l.endpointmanager.admin.DeviceAdminRepository
import com.t4r4l.endpointmanager.admin.T4r4LDeviceAdminReceiver

class MainActivity : android.app.Activity() {
    private val repository by lazy { DeviceAdminRepository(this) }
    private lateinit var content: LinearLayout
    private var root: ByteArray? = null
    private var caLabel: TextView? = null
    private var working = false
    private var inventoryExport: String? = null
    private val uiPrefs by lazy { getSharedPreferences("endpoint_ui", MODE_PRIVATE) }
    private val polish get() = uiPrefs.getString("language", "en") == "pl"
    private fun tx(value: String): String {
        if (polish) return value
        english[value]?.let { return it }
        english.entries.firstOrNull { (source, _) -> source.endsWith(": ") && value.startsWith(source) }
            ?.let { (source, target) -> return target + value.removePrefix(source) }
        return value.replace("; aplikacja nie żąda uprawnień runtime.", "; the app requests no runtime permissions.")
            .replace("; polityki nie są stosowane.", "; policies are not applied.")
    }

    private val english = mapOf(
        "Zarządzanie urządzeniem" to "Device management", "Status administracyjny" to "Administration status",
        "Urządzenie" to "Device", "Producent" to "Manufacturer", "Model" to "Model", "Android" to "Android",
        "Poziom API" to "API level", "Wersja aplikacji" to "App version", "TSM Endpoint" to "TSM Endpoint",
        "Zarejestruj w TSM" to "Enroll with TSM", "Synchronizuj z TSM" to "Sync with TSM",
        "Samodzielny" to "Standalone", "Aktywny" to "Active", "Nieaktywny" to "Inactive",
        "Device Administrator" to "Device Administrator", "Device Owner" to "Device Owner", "Profile Owner" to "Profile Owner",
        "Zadeklarowane funkcje administracyjne" to "Declared administration functions",
        "Diagnostyka uprawnień" to "Permission diagnostics", "Odśwież status" to "Refresh status",
        "Aktywuj Device Administrator" to "Activate Device Administrator", "Instrukcje ADB i usuwania" to "ADB and removal instructions",
        "Eksportuj lokalny inwentarz JSON" to "Export local inventory JSON", "Pozycje inwentarza" to "Inventory entries",
        "Blokuj zrzuty ekranu (polityka lokalna)" to "Block screenshots (local policy)",
        "Wróć do użytkownika głównego" to "Return to primary user", "Nie można odczytać stanu TSM" to "Cannot read TSM status",
        "Brak zadeklarowanych polityk." to "No declared policies.", "nieznany" to "unknown", "nieznana" to "unknown",
        "Eksportuj JSON" to "Export JSON", "Zamknij" to "Close", "Anuluj" to "Cancel", "Zastosuj" to "Apply",
        "Nie udało się zapisać JSON: " to "Could not save JSON: ", "Inwentarz niedostępny" to "Inventory unavailable",
        "Rotacja klucza Endpoint" to "Rotate the Endpoint key",
        "Rejestracja w TSM" to "Enroll in TSM",
        "Zarejestruj" to "Enroll",
        "Wybierz plik CA" to "Choose CA file",
        "Wybierz zaufany Root CA serwera" to "Select the server trust root",
        "Zweryfikowano Root CA" to "Root CA verified",
        "Nieprawidłowy Root CA" to "Invalid Root CA",
        "Endpoint · diagnostyka" to "Endpoint diagnostics",
        "ADB: provisionowanie i usuwanie" to "ADB provisioning and removal",
        "Ustawienia administratora" to "Administrator settings",
        "Błąd API: " to "API error: ",
        "Nazwa urządzenia (opcjonalna)" to "Device name (optional)",
        "Android odrzucił wylogowanie." to "Android rejected the logout request.",
        "Blokować zrzuty ekranu w całym urządzeniu?" to "Block screenshots across the entire device?",
        "Nie można otworzyć ekranu aktywacji: " to "Could not open the activation screen: ",
        "Nie można wrócić" to "Could not return to the primary user", "Odłącz" to "Disconnect",
        "Odłączyć TSM i wycofać lokalną politykę Endpoint?" to "Disconnect TSM and withdraw the local Endpoint policy?",
        "Potwierdź dopiero po unieważnieniu starego urządzenia w panelu TSM." to "Confirm only after revoking the old device in the TSM panel.",
        "Przejdź do trybu samodzielnego" to "Switch to standalone mode",
        "Stary certyfikat unieważniony" to "Old certificate revoked",
        "Tryb samodzielny nie nakłada ograniczeń." to "Standalone mode does not enforce restrictions.",
        "Usuń stary klucz po unieważnieniu certyfikatu" to "Remove old key after certificate revocation",
        "Wróć" to "Return", "Wymień klucz i certyfikat" to "Rotate key and certificate",
        "Wylogować tego użytkownika dodatkowego i wrócić do użytkownika głównego Androida?" to "Log out this secondary user and return to the primary Android user?",
        "Nie udało się odczytać statusu administratora: " to "Could not read administrator status: ",
        "Nie udało się odczytać statusu Device Owner: " to "Could not read Device Owner status: ",
        "Nie udało się odczytać statusu Profile Owner: " to "Could not read Profile Owner status: ",
        "Nie udało się odczytać deklarowanych polityk: " to "Could not read declared policies: ",
        "Android API " to "Android API ", "; aplikacja nie żąda uprawnień runtime." to "; the app requests no runtime permissions.",
        "To urządzenie nie zgłasza funkcji Device Administrator." to "This device does not report Device Administrator support.",
        "System nie obsługuje trybu Device Owner." to "The system does not support Device Owner mode.",
        "Administrator nie jest aktywny; polityki nie są stosowane." to "The administrator is inactive; policies are not applied.",
        "Nie udało się zapisać JSON: " to "Could not save JSON: ",
        "Nieprawidłowy Root CA: " to "Invalid Root CA: ", "nieznany błąd" to "unknown error",
        "Nie można otworzyć ekranu aktywacji: " to "Could not open the activation screen: ",
        "Android odrzucił wylogowanie." to "Android rejected the logout request.",
        "limitowanie hasła" to "password limits", "monitorowanie nieudanych logowań" to "failed login monitoring",
        "reset hasła" to "password reset", "blokowanie urządzenia" to "device lock",
        "kasowanie danych" to "data wipe", "wygasanie hasła" to "password expiration",
        "wyłączanie aparatu" to "camera disable", "ograniczanie funkcji ekranu blokady" to "keyguard feature restrictions"
    )

    @Deprecated("Activity result callback for the platform document picker")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 43 && resultCode == RESULT_OK) {
            data?.data?.let { uri -> runCatching { contentResolver.openOutputStream(uri)?.use { it.write((inventoryExport ?: "{}").toByteArray()) } }
                .onFailure { Toast.makeText(this, tx("Nie udało się zapisać JSON: ") + it.message, Toast.LENGTH_LONG).show() } }
            inventoryExport = null
            return
        }
        if (requestCode != 42 || resultCode != RESULT_OK) return
        val document = data?.data ?: return
        val result = runCatching { readRoot(document).also { EndpointClient(this).validateRoot(it) } }
        root = result.getOrNull()
        caLabel?.text = if (root == null) tx("Nieprawidłowy Root CA: ") + (result.exceptionOrNull()?.message ?: tx("nieznany błąd"))
            else tx("Zweryfikowano Root CA")
    }

    private fun readRoot(document: Uri): ByteArray = contentResolver.openInputStream(document)!!.use { stream ->
        val output = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(4096)
        while (true) {
            val size = stream.read(buffer)
            if (size == -1) break
            require(output.size() + size <= 16384)
            output.write(buffer, 0, size)
        }
        output.toByteArray()
    }

    private fun endpointAction(operation: (EndpointClient) -> Unit) {
        if (working) return
        working = true
        EndpointClient.executor.execute {
            val client = EndpointClient(applicationContext)
            val error = runCatching { operation(client) }.exceptionOrNull()
            runOnUiThread {
                working = false
                if (!isDestroyed) {
                    if (error != null) AlertDialog.Builder(this).setTitle(tx("Endpoint · diagnostyka"))
                        .setMessage(client.explain(error)).setPositiveButton("OK", null).show()
                    refresh()
                }
            }
        }
    }

    private fun enrollmentDialog() {
        val rotating = EndpointClient(this).hasEnrollment()
        root = null
        val form = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), 0, dp(20), 0)
        }
        val url = EditText(this).apply {
            hint = "https://serwer:9443"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_URI
        }
        val token = EditText(this).apply {
            hint = "Jednorazowy token"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        val name = EditText(this).apply {
            hint = tx("Nazwa urządzenia (opcjonalna)")
            inputType = android.text.InputType.TYPE_CLASS_TEXT
            filters = arrayOf(android.text.InputFilter.LengthFilter(120))
        }
        form.addView(url)
        form.addView(token)
        form.addView(name)
        val label = text("Wybierz zaufany Root CA serwera", 14f)
        caLabel = label
        form.addView(label)
        form.addView(button("Wybierz plik CA") {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "*/*"
            }, 42)
        })
        val dialog = AlertDialog.Builder(this).setTitle(tx(if (rotating) "Rotacja klucza Endpoint" else "Rejestracja w TSM")).setView(form)
            .setPositiveButton(tx(if (rotating) "Wymień klucz i certyfikat" else "Zarejestruj"), null)
            .setNegativeButton(tx("Anuluj"), null).create()
        dialog.setOnDismissListener { root = null; caLabel = null }
        dialog.show()
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            val ca = root
            if (ca == null) {
                label.text = tx("Wybierz zaufany Root CA serwera")
            } else {
                val address = url.text.toString()
                val code = token.text.toString().trim()
                val deviceName = name.text.toString().trim()
                token.text.clear()
                dialog.dismiss()
                endpointAction {
                    if (rotating) it.rotateEnrollment(address, code, ca, deviceName)
                    else it.enroll(address, code, ca, deviceName)
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        render()
    }

    override fun onResume() {
        super.onResume()
        if (::content.isInitialized) refresh()
    }

    private fun render() {
        val scroll = ScrollView(this)
        scroll.setOnApplyWindowInsetsListener { view, insets ->
            val top = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                insets.getInsets(android.view.WindowInsets.Type.systemBars()).top
            } else {
                insets.systemWindowInsetTop
            }
            val bottom = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                insets.getInsets(android.view.WindowInsets.Type.systemBars()).bottom
            } else {
                insets.systemWindowInsetBottom
            }
            view.setPadding(0, top, 0, bottom)
            insets
        }
        content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(28))
        }
        scroll.addView(content)
        setContentView(scroll)
        refresh()
    }

    private fun refresh() {
        content.removeAllViews()
        content.addView(text("T4r4L Endpoint Manager", 25f, true))
        content.addView(button(if (polish) "Język: Polski" else "Language: English") {
            uiPrefs.edit().putString("language", if (polish) "en" else "pl").apply(); refresh()
        })
        content.addView(text(tx("Zarządzanie urządzeniem") + " · ${BuildConfig.VERSION_NAME}", 14f))
        content.addView(spacer(18))
        section("Status administracyjny")
        val status = repository.readStatus()
        row("Device Administrator", yesNo(status.administratorActive))
        row("Device Owner", yesNo(status.deviceOwner))
        row("Profile Owner", yesNo(status.profileOwner))
        if (Build.VERSION.SDK_INT >= 28 && status.profileOwner && !getSystemService(android.os.UserManager::class.java).isManagedProfile) {
            content.addView(button("Wróć do użytkownika głównego") {
                AlertDialog.Builder(this)
                    .setMessage(tx("Wylogować tego użytkownika dodatkowego i wrócić do użytkownika głównego Androida?"))
                    .setNegativeButton(tx("Anuluj"), null)
                    .setPositiveButton(tx("Wróć")) { _, _ ->
                        runCatching {
                            val dpm = getSystemService(DevicePolicyManager::class.java)
                            val admin = ComponentName(this, T4r4LDeviceAdminReceiver::class.java)
                            check(dpm.logoutUser(admin) == UserManager.USER_OPERATION_SUCCESS) { "Android odrzucił wylogowanie." }
                        }.onFailure { error ->
                            AlertDialog.Builder(this).setTitle(tx("Nie można wrócić"))
                                .setMessage(error.message ?: error.javaClass.simpleName).setPositiveButton("OK", null).show()
                        }
                    }.show()
            })
        }
        content.addView(spacer(14))
        section("Urządzenie")
        row("Producent", Build.MANUFACTURER.orEmpty().ifBlank { "nieznany" })
        row("Model", Build.MODEL.orEmpty().ifBlank { "nieznany" })
        row("Android", Build.VERSION.RELEASE ?: "nieznana")
        row("Poziom API", Build.VERSION.SDK_INT.toString())
        row("Wersja aplikacji", "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})")
        val local = runCatching { EndpointClient(this).localInventory() }.getOrNull()
        content.addView(button("Eksportuj lokalny inwentarz JSON") {
            inventoryExport = local?.toString(2) ?: "{}"
            val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE); type = "application/json"
                putExtra(Intent.EXTRA_TITLE, "endpoint-device-inventory.json")
            }
            startActivityForResult(intent, 43)
        })
        if (local != null) row("Pozycje inwentarza", local.optJSONObject("categories")?.keys()?.asSequence()?.sumOf { local.optJSONObject("categories")?.optJSONArray(it)?.length() ?: 0 }?.toString() ?: "0")
        content.addView(spacer(14))
        section("TSM Endpoint")
        val connection = runCatching { EndpointClient(this).status() }.getOrDefault("Nie można odczytać stanu TSM")
        content.addView(text(tx(connection), 14f))
        val endpoint = EndpointClient(this)
        if (!endpoint.hasEnrollment()) {
            content.addView(button("Zarejestruj w TSM") { enrollmentDialog() })
        }
        if (endpoint.canManageScreenCaptureLocally()) {
            val dpm = getSystemService(DevicePolicyManager::class.java)
            val admin = ComponentName(this, T4r4LDeviceAdminReceiver::class.java)
            if (dpm.isDeviceOwnerApp(packageName) && dpm.isAdminActive(admin)) {
                content.addView(CheckBox(this).apply {
                    text = tx("Blokuj zrzuty ekranu (polityka lokalna)")
                    isChecked = runCatching { dpm.getScreenCaptureDisabled(admin) }.getOrDefault(false)
                    setOnCheckedChangeListener { _, checked ->
                        val apply = {
                            runCatching { endpoint.applyLocalScreenCapture(checked) }
                                .onFailure { isChecked = !checked; Toast.makeText(this@MainActivity, tx("Błąd API: ") + it.message, Toast.LENGTH_LONG).show() }
                        }
                        if (checked) AlertDialog.Builder(this@MainActivity).setMessage(tx("Blokować zrzuty ekranu w całym urządzeniu?"))
                            .setNegativeButton(tx("Anuluj")) { _, _ -> isChecked = false }
                            .setPositiveButton(tx("Zastosuj")) { _, _ -> apply() }.show()
                        else apply()
                    }
                })
            }
        }
        if (endpoint.hasEnrollment()) {
            content.addView(button("Synchronizuj z TSM") { EndpointSync.schedule(this); refresh() })
            if (EndpointClient(this).retiredDeviceId() != null) {
                content.addView(button("Usuń stary klucz po unieważnieniu certyfikatu") {
                    AlertDialog.Builder(this)
                        .setMessage(tx("Potwierdź dopiero po unieważnieniu starego urządzenia w panelu TSM."))
                        .setNegativeButton(tx("Anuluj"), null)
                        .setPositiveButton(tx("Stary certyfikat unieważniony")) { _, _ ->
                            endpointAction { it.completeRotation() }
                        }.show()
                })
            }
            content.addView(button("Wymień klucz i certyfikat") { enrollmentDialog() })
            content.addView(button("Przejdź do trybu samodzielnego") {
                AlertDialog.Builder(this).setMessage(tx("Odłączyć TSM i wycofać lokalną politykę Endpoint?"))
                    .setNegativeButton(tx("Anuluj"), null)
                    .setPositiveButton(tx("Odłącz")) { _, _ -> endpointAction { it.disconnect() } }.show()
            })
        }
        content.addView(spacer(14))
        section("Zadeklarowane funkcje administracyjne")
        content.addView(text(if (status.declaredAdminPolicies.isEmpty()) "Brak zadeklarowanych polityk." else status.declaredAdminPolicies.joinToString("\n") { "• $it" }, 15f))
        content.addView(spacer(14))
        section("Diagnostyka uprawnień")
        status.diagnostics.forEach { content.addView(text("• ${tx(it)}", 14f)) }
        content.addView(spacer(18))
        content.addView(button("Odśwież status") { refresh() })
        content.addView(button("Aktywuj Device Administrator") { requestAdmin() })
        content.addView(button("Instrukcje ADB i usuwania") { showInstructions() })
    }

    private fun requestAdmin() {
        val intent = Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN).apply {
            putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, ComponentName(this@MainActivity, T4r4LDeviceAdminReceiver::class.java))
            putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION, tx("Tryb samodzielny nie nakłada ograniczeń."))
        }
        runCatching { startActivity(intent) }.onFailure {
            Toast.makeText(this, tx("Nie można otworzyć ekranu aktywacji: ") + it.message, Toast.LENGTH_LONG).show()
        }
    }

    private fun showInstructions() {
        val pkg = packageName
        val instructions = if (polish) """
            Instalacja publicznego APK 1.0.0:
            adb install -r dist/T4r4L-Endpoint-Manager-1.0.0.apk

            Aktywacja Device Owner (nowe urządzenie, przed dodaniem kont):
            adb shell dpm set-device-owner $pkg/.admin.T4r4LDeviceAdminReceiver

            Sprawdzenie stanu:
            adb shell dumpsys device_policy

            Android pozwala aktywować Device Owner tylko podczas pierwszej konfiguracji lub na czystym urządzeniu bez kont. Producent może dodatkowo zablokować tę operację.
        """.trimIndent() else """
            Install the public 1.0.0 APK:
            adb install -r dist/T4r4L-Endpoint-Manager-1.0.0.apk

            Activate Device Owner (fresh device, before adding accounts):
            adb shell dpm set-device-owner $pkg/.admin.T4r4LDeviceAdminReceiver

            Check status:
            adb shell dumpsys device_policy

            Android allows Device Owner provisioning only during initial setup or on a clean device with no accounts. An OEM may also block this operation.
        """.trimIndent()
        AlertDialog.Builder(this).setTitle(tx("ADB: provisionowanie i usuwanie"))
            .setMessage(instructions)
            .setPositiveButton(tx("Zamknij"), null)
            .setNeutralButton(tx("Ustawienia administratora")) { _, _ ->
                runCatching { startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) }
            }
            .show()
    }

    private fun section(value: String) { content.addView(text(tx(value), 18f, true)) }
    private fun row(label: String, value: String) {
        content.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(5), 0, dp(5))
            addView(text(tx(label), 15f), LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(text(tx(value), 15f, true))
        })
    }
    private fun button(label: String, action: () -> Unit) = Button(this).apply {
        text = tx(label)
        setOnClickListener { action() }
        contentDescription = tx(label)
    }
    private fun text(value: String, size: Float, bold: Boolean = false) = TextView(this).apply {
        text = tx(value)
        textSize = size
        if (bold) setTypeface(typeface, android.graphics.Typeface.BOLD)
        setPadding(0, dp(3), 0, dp(3))
    }
    private fun spacer(height: Int) = View(this).apply {
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(height))
    }
    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()
    private fun yesNo(value: Boolean) = tx(if (value) "Aktywny" else "Nieaktywny")
}
