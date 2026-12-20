package com.t4r4l.endpointmanager.management

import android.app.admin.DevicePolicyManager
import android.app.admin.PackagePolicy
import android.app.admin.SystemUpdatePolicy
import android.app.admin.WifiSsidPolicy
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.net.ProxyInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiSsid
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.os.UserManager
import android.os.PersistableBundle
import android.os.Process
import android.os.UserHandle
import android.graphics.Color
import android.security.AttestedKeyPair
import android.util.Base64
import android.util.Log
import java.io.PrintWriter
import java.io.StringWriter
import com.t4r4l.endpointmanager.BuildConfig
import com.t4r4l.endpointmanager.admin.T4r4LDeviceAdminReceiver
import org.json.JSONArray
import org.json.JSONObject
import java.net.Proxy
import java.net.URI
import java.net.InetAddress
import java.net.Socket
import java.net.ConnectException
import java.net.UnknownHostException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Principal
import java.security.PrivateKey
import java.security.Signature
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.cert.Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.Executors
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509KeyManager
import javax.net.ssl.SSLHandshakeException
import java.net.SocketTimeoutException

class EndpointClient(private val context: Context) {
    companion object {
        val executor = Executors.newSingleThreadExecutor()
        private const val DEVICE_KEY = "tsm-endpoint-device-v1"
        private const val DEVICE_KEY_V2 = "tsm-endpoint-device-v2"
        private const val STORAGE_KEY = "tsm-endpoint-storage-v1"
        private const val PATH = "/api/endpoint/v1/device/"
        private const val DAY = 86400L
        private const val TAG = "T4r4LEndpoint"
        private val uuid = Regex("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
        private val aad = "TSM-ENDPOINT-ANDROID-V1".toByteArray()
    }

    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val prefs = context.getSharedPreferences("endpoint_v1", Context.MODE_PRIVATE)
    private val manager = context.getSystemService(DevicePolicyManager::class.java)
    private val userManager = context.getSystemService(UserManager::class.java)
    private val admin = ComponentName(context, T4r4LDeviceAdminReceiver::class.java)
    private val diagnosticTranslations = mapOf(
        "Samodzielny" to "Standalone",
        "Dostęp odrzucony. Sprawdź rejestrację w TSM." to "Access denied. Check the TSM enrollment.",
        "Połączony" to "Connected",
        "Offline · synchronizacja zostanie ponowiona" to "Offline · synchronization will be retried",
        "TSM odrzucił format rejestracji (HTTP 400). Sprawdź format klucza publicznego i podpis proof." to "TSM rejected the enrollment request (HTTP 400). Check the public key format and proof signature.",
        "TSM odrzucił raport synchronizacji (HTTP 400). Sprawdź identyfikatory raportowanych polityk." to "TSM rejected the sync report (HTTP 400). Check reported policy identifiers.",
        "TSM odrzucił szczegółowy inwentarz (HTTP 400)." to "TSM rejected the detailed inventory (HTTP 400).",
        "Token jest nieprawidłowy, wykorzystany lub wygasł (HTTP 401). Wygeneruj nowy token." to "The token is invalid, already used or expired (HTTP 401). Generate a new token.",
        "TSM nie znalazł API Endpoint v1 pod tym adresem (HTTP 404). Sprawdź adres i port 9443." to "TSM did not find Endpoint API v1 at this address (HTTP 404). Check the address and port 9443.",
        "TSM odrzucił rejestrację z powodu konfliktu lub limitu urządzeń (HTTP 409)." to "TSM rejected enrollment because of a conflict or device limit (HTTP 409).",
        "TSM ograniczył liczbę prób (HTTP 429). Odczekaj minutę." to "TSM rate limited the request (HTTP 429). Wait one minute.",
        "TSM nie może teraz odczytać magazynu kluczy Endpoint (HTTP 503). Sprawdź log serwera." to "TSM cannot read the Endpoint key store (HTTP 503). Check the server log.",
        "Uzgodnienie TLS nie powiodło się. Sprawdź Root CA, datę ważności i SAN adresu serwera." to "TLS handshake failed. Check the Root CA, certificate validity and server address SAN.",
        "Nie można rozpoznać nazwy serwera. Sprawdź adres DNS lub użyj adresu IP z certyfikatu SAN." to "The server name could not be resolved. Check DNS or use an IP address present in the certificate SAN.",
        "Nie można otworzyć połączenia TCP. Sprawdź adres, port 9443 i regułę zapory LAN." to "Could not open a TCP connection. Check the address, port 9443 and LAN firewall rule.",
        "Przekroczono limit czasu połączenia z TSM. Sprawdź sieć LAN i dostępność serwera." to "The connection to TSM timed out. Check the LAN and server availability.",
        "Wybrany certyfikat nie jest urzędem CA." to "The selected certificate is not a CA.",
        "Walidacja adresu, tokenu i Root CA" to "Validating the address, token and Root CA",
        "Generowanie klucza urządzenia w Android Keystore" to "Generating the device key in Android Keystore",
        "POST /api/endpoint/v1/device/enroll bez certyfikatu klienta" to "POST /api/endpoint/v1/device/enroll without a client certificate",
        "Walidacja certyfikatu klienta i odpowiedzi serwera" to "Validating the client certificate and server response",
        "Odmowa dostępu" to "Access denied",
        "Utrata połączenia" to "Connection lost"
    )
    private fun localized(message: String): String {
        if (prefs.getString("language", "en") == "pl") return message
        if (message.contains('\n')) return message.lineSequence().joinToString("\n") { localized(it) }
        diagnosticTranslations[message]?.let { return it }
        diagnosticTranslations.keys.firstOrNull { message.startsWith("$it: ") }?.let { stage ->
            return diagnosticTranslations.getValue(stage) + message.removePrefix(stage)
        }
        return when {
            message.startsWith("TSM zwrócił HTTP ") -> message.replace("TSM zwrócił", "TSM returned")
                .replace("dla Endpoint /", "for Endpoint /")
            message.startsWith("Błąd Endpoint ") -> message.replace("Błąd Endpoint ", "Endpoint error ")
                .replace(": brak szczegółów", ": no details available")
            message.startsWith("Nie można ") -> message.replace("Nie można ", "Could not ")
            else -> message.replace(" · Polityka ", " · Policy ")
        }
    }
    private fun now() = System.currentTimeMillis() / 1000
    private fun encode(data: ByteArray) = Base64.encodeToString(data, Base64.NO_WRAP)
    private fun decode(data: String) = Base64.decode(data, Base64.DEFAULT)
    private fun certificate(bytes: ByteArray): X509Certificate {
        val encoded = if (bytes.toString(Charsets.US_ASCII).contains("-----BEGIN CERTIFICATE-----")) {
            val pem = bytes.toString(Charsets.US_ASCII)
                .replace(Regex("-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\\s"), "")
            Base64.decode(pem, Base64.DEFAULT)
        } else bytes
        return CertificateFactory.getInstance("X.509").generateCertificate(encoded.inputStream()) as X509Certificate
    }

    fun explain(error: Throwable): String {
        val stage = (error as? EndpointStageException)?.stage
        val rootCause = generateSequence(error) { it.cause }.last()
        val cause = generateSequence(error) { it.cause }.firstOrNull {
            it is HttpError || it is SSLHandshakeException || it is UnknownHostException ||
                it is ConnectException || it is SocketTimeoutException
        } ?: rootCause
        val detail = when (cause) {
            is HttpError -> when (cause.status) {
                400 -> when (cause.action) {
                    "enroll" -> "TSM odrzucił format rejestracji (HTTP 400). Sprawdź format klucza publicznego i podpis proof."
                    "sync" -> "TSM odrzucił raport synchronizacji (HTTP 400). Sprawdź identyfikatory raportowanych polityk."
                    "inventory" -> "TSM odrzucił szczegółowy inwentarz (HTTP 400)."
                    else -> "TSM odrzucił żądanie Endpoint ${cause.action} (HTTP 400)."
                }
                401 -> "Token jest nieprawidłowy, wykorzystany lub wygasł (HTTP 401). Wygeneruj nowy token."
                404 -> "TSM nie znalazł API Endpoint v1 pod tym adresem (HTTP 404). Sprawdź adres i port 9443."
                409 -> "TSM odrzucił rejestrację z powodu konfliktu lub limitu urządzeń (HTTP 409)."
                429 -> "TSM ograniczył liczbę prób (HTTP 429). Odczekaj minutę."
                503 -> "TSM nie może teraz odczytać magazynu kluczy Endpoint (HTTP 503). Sprawdź log serwera."
                else -> "TSM zwrócił HTTP ${cause.status} dla Endpoint / ${cause.action}."
            }
            is SSLHandshakeException -> "Uzgodnienie TLS nie powiodło się. Sprawdź Root CA, datę ważności i SAN adresu serwera."
            is UnknownHostException -> "Nie można rozpoznać nazwy serwera. Sprawdź adres DNS lub użyj adresu IP z certyfikatu SAN."
            is ConnectException -> "Nie można otworzyć połączenia TCP. Sprawdź adres, port 9443 i regułę zapory LAN."
            is SocketTimeoutException -> "Przekroczono limit czasu połączenia z TSM. Sprawdź sieć LAN i dostępność serwera."
            else -> "Błąd Endpoint ${cause.javaClass.simpleName}: ${cause.message?.take(180) ?: "brak szczegółów"}"
        }
        return localized(if (stage == null) detail else "$stage: $detail")
    }

    fun diagnostic(error: Throwable): String {
        val output = StringWriter()
        error.printStackTrace(PrintWriter(output))
        var trace = output.toString()
            .replace(Regex("-----BEGIN [^-]+-----[\\s\\S]*?-----END [^-]+-----"), "[REDACTED PEM]")
            .replace(Regex("(?i)\\b[0-9a-f]{64}\\b"), "[REDACTED TOKEN OR HASH]")
            .replace(Regex("(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/=])"), "[REDACTED BASE64]")
            .replace(Regex("(?i)(token|proof|private[ _-]?key)\\s*[:=]\\s*[^\\s,;]+"), "\$1=[REDACTED]")
            .replace(Regex("(https?://)[^/@\\s]+@"), "\$1[REDACTED]@")
            .replace(Regex("\\?[^#\\s]+"), "?[REDACTED]")
        if (trace.length > 24000) trace = trace.take(24000) + "\n[diagnostic truncated]"
        return trace
    }

    private fun logDiagnostic(error: Throwable) {
        val diagnostic = diagnostic(error)
        diagnostic.lineSequence().forEachIndexed { index, line ->
            line.chunked(3000).forEachIndexed { part, chunk ->
                Log.e(TAG, "TLS-DIAGNOSTIC[$index:$part] $chunk")
            }
        }
    }

    fun validateRoot(bytes: ByteArray) {
        val cert = certificate(bytes)
        cert.checkValidity()
        require(cert.basicConstraints >= 0) { "Wybrany certyfikat nie jest urzędem CA." }
    }

    private class EndpointStageException(val stage: String, cause: Throwable) : Exception(cause)
    private fun activeKeyAlias(state: JSONObject) = state.optString("keyAlias", DEVICE_KEY).ifBlank { DEVICE_KEY }
    private fun privateKey(alias: String) = store.getKey(alias, null) as PrivateKey
    fun hasEnrollment() = read() != null

    fun canManageScreenCaptureLocally(): Boolean {
        val state = read() ?: return true
        return state.optBoolean("localManagementEnabled") &&
            state.optJSONObject("policyStates")?.has("screenCaptureDisabled") != true
    }

    fun applyLocalScreenCapture(disabled: Boolean) {
        check(canManageScreenCaptureLocally())
        check(manager.isDeviceOwnerApp(context.packageName) && manager.isAdminActive(admin))
        manager.setScreenCaptureDisabled(admin, disabled)
    }
    fun localInventory(): JSONObject = detailedInventory(read() ?: JSONObject())

    private fun storageKey(): SecretKey {
        (store.getKey(STORAGE_KEY, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(STORAGE_KEY, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
            generateKey()
        }
    }

    private fun read(): JSONObject? {
        val value = prefs.getString("state", null) ?: return null
        val bytes = decode(value)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, storageKey(), GCMParameterSpec(128, bytes.copyOfRange(0, 12)))
        cipher.updateAAD(aad)
        return JSONObject(cipher.doFinal(bytes, 12, bytes.size - 12).toString(Charsets.UTF_8))
    }

    private fun save(state: JSONObject) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, storageKey())
        cipher.updateAAD(aad)
        val sealed = cipher.iv + cipher.doFinal(state.toString().toByteArray())
        check(prefs.edit().putString("state", encode(sealed)).commit())
    }

    fun status(): String {
        val state = read() ?: return "Samodzielny"
        val status = when {
            state.optBoolean("rejected") -> "Dostęp odrzucony. Sprawdź rejestrację w TSM."
            now() - state.optLong("seen") < 1800 && !state.optBoolean("offline") -> "Połączony"
            else -> "Offline · synchronizacja zostanie ponowiona"
        }
        val diagnostic = state.optString("lastError")
        val log = state.optJSONArray("log") ?: JSONArray()
        val entries = (maxOf(0, log.length() - 6) until log.length()).joinToString("\n") { log.getString(it) }
        return listOf(localized(status), state.getString("url"), localized(diagnostic), localized(entries))
            .filter { it.isNotBlank() }.joinToString("\n")
    }

    private fun log(state: JSONObject, operation: String) {
        val entries = state.optJSONArray("log") ?: JSONArray()
        while (entries.length() >= 40) entries.remove(0)
        entries.put("${java.util.Date()} · $operation")
        state.put("log", entries)
    }

    fun enroll(url: String, token: String, root: ByteArray, name: String) {
        check(read() == null)
        register(url, token, root, name, null)
    }

    fun rotateEnrollment(url: String, token: String, root: ByteArray, name: String) {
        val previous = read() ?: throw IllegalStateException("Brak aktywnej rejestracji Endpoint.")
        register(url, token, root, name, previous)
    }

    private fun register(url: String, token: String, root: ByteArray, name: String, previous: JSONObject?) {
        var stage = "Walidacja adresu, tokenu i Root CA"
        try {
        require(token.matches(Regex("[A-F0-9]{64}")))
        require(name.length <= 120 && name.none { it.isISOControl() })
        val uri = URI(url.trim())
        require(uri.scheme == "https" && uri.host != null && uri.userInfo == null && uri.query == null &&
            uri.rawFragment == null && uri.path in listOf("", "/") && (uri.port == -1 || uri.port in 1..65535))
        val rootCert = certificate(root)
        rootCert.checkValidity()
        require(rootCert.basicConstraints >= 0)
        stage = "Generowanie klucza urządzenia w Android Keystore"
        val previousAlias = previous?.let(::activeKeyAlias)
        val keyAlias = when (previousAlias) {
            DEVICE_KEY -> DEVICE_KEY_V2
            DEVICE_KEY_V2 -> DEVICE_KEY
            else -> DEVICE_KEY_V2
        }
        if (keyAlias != previousAlias) store.deleteEntry(keyAlias)
        val pair = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
            initialize(KeyGenParameterSpec.Builder(keyAlias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256,
                    KeyProperties.DIGEST_SHA384, KeyProperties.DIGEST_SHA512)
                .build())
            generateKeyPair()
        }
        val proof = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update("TSM-ENDPOINT-ENROLL-V1:$token".toByteArray(Charsets.US_ASCII))
            sign()
        }
        val state = JSONObject().put("url", uri.toString().trimEnd('/')).put("root", encode(rootCert.encoded))
            .put("name", name).put("keyAlias", keyAlias)
        stage = "POST /api/endpoint/v1/device/enroll bez certyfikatu klienta"
        val answer = request(state, "enroll", JSONObject().put("token", token)
            .put("key", encode(pair.public.encoded)).put("proof", encode(proof)), false)
        stage = "Walidacja certyfikatu klienta i odpowiedzi serwera"
        val id = answer.getString("id")
        require(uuid.matches(id))
        state.put("id", id).put("ca", answer.getString("ca")).put("signer", answer.getString("signer"))
        validateClientCertificate(state, answer.getString("cert"), keyAlias)
        signerKey(state)
        state.put("cert", answer.getString("cert"))
        if (previous != null) {
            state.put("retiredDeviceId", previous.getString("id"))
                .put("retiredKeyAlias", previousAlias)
            if (previous.optBoolean("managedScreenCapture")) state.put("managedScreenCapture", true)
        }
        log(state, "Rejestracja")
        save(state)
        EndpointSync.schedule(context)
        } catch (error: Exception) {
            throw EndpointStageException(stage, error)
        }
    }

    fun disconnect() {
        val state = read() ?: return
        check(state.optBoolean("localManagementEnabled") && !state.optBoolean("managedScreenCapture")) { "Local management is disabled or a server policy is still enforced." }
        if (state.optBoolean("managedScreenCapture") && manager.isDeviceOwnerApp(context.packageName))
            manager.setScreenCaptureDisabled(admin, false)
        check(prefs.edit().remove("state").commit())
        store.deleteEntry(activeKeyAlias(state))
        state.optString("retiredKeyAlias").takeIf { it.isNotBlank() }?.let(store::deleteEntry)
        EndpointSync.cancel(context)
    }

    fun retiredDeviceId(): String? = read()?.optString("retiredDeviceId")?.takeIf { it.isNotBlank() }

    fun completeRotation() {
        val state = read() ?: return
        state.optString("retiredKeyAlias").takeIf { it.isNotBlank() && it != activeKeyAlias(state) }
            ?.let(store::deleteEntry)
        state.remove("retiredKeyAlias")
        state.remove("retiredDeviceId")
        save(state)
    }

    private fun validateClientCertificate(state: JSONObject, value: String,
        keyAlias: String = activeKeyAlias(state)): X509Certificate {
        val leaf = certificate(decode(value))
        val ca = certificate(decode(state.getString("ca")))
        leaf.checkValidity()
        ca.checkValidity()
        require(ca.basicConstraints >= 0 && leaf.issuerX500Principal == ca.subjectX500Principal)
        leaf.verify(ca.publicKey)
        require(leaf.publicKey.encoded.contentEquals(store.getCertificate(keyAlias).publicKey.encoded))
        require("1.3.6.1.5.5.7.3.2" in leaf.extendedKeyUsage && leaf.basicConstraints == -1)
        return leaf
    }

    private fun tls(state: JSONObject, authenticated: Boolean): SSLContext {
        val root = certificate(decode(state.getString("root")))
        val trust = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null)
            setCertificateEntry("endpoint-tls", root)
        }
        val trustManager = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trust) }
        val keys = if (authenticated) {
            val keyAlias = activeKeyAlias(state)
            val chain = arrayOf(certificate(decode(state.getString("cert"))), certificate(decode(state.getString("ca"))))
            arrayOf<X509KeyManager>(object : X509KeyManager {
                override fun chooseClientAlias(types: Array<out String>, issuers: Array<out Principal>?,
                    socket: java.net.Socket?): String? {
                    val alias = if (types.any(::supportsDeviceKey)) keyAlias else null
                    Log.i(TAG, "mTLS client alias selection types=${types.joinToString()} selected=${alias ?: "none"}")
                    return alias
                }
                override fun getClientAliases(type: String, issuers: Array<out Principal>?) =
                    if (supportsDeviceKey(type)) arrayOf(keyAlias) else null
                override fun getCertificateChain(alias: String): Array<X509Certificate>? {
                    val selected = if (alias == keyAlias) chain.clone() else null
                    Log.i(TAG, "mTLS certificate chain requested aliasMatch=${selected != null} certificates=${selected?.size ?: 0}")
                    return selected
                }
                override fun getPrivateKey(alias: String): PrivateKey? {
                    val selected = if (alias == keyAlias) privateKey(keyAlias) else null
                    Log.i(TAG, "mTLS private key requested aliasMatch=${selected != null} algorithm=${selected?.algorithm ?: "none"}")
                    return selected
                }
                override fun chooseServerAlias(type: String, issuers: Array<out Principal>?, socket: java.net.Socket?) = null
                override fun getServerAliases(type: String, issuers: Array<out Principal>?): Array<String>? = null
            })
        } else null
        return SSLContext.getInstance("TLS").apply { init(keys, trustManager.trustManagers, null) }
    }

    private fun supportsDeviceKey(type: String): Boolean =
        type.equals("EC", true) || type.equals("ECDSA", true) || type.contains("ECDSA", true) ||
            type.startsWith("EC_", true)

    private class HttpError(val status: Int, val action: String) : Exception()

    private class ModernTls(private val delegate: SSLSocketFactory) : SSLSocketFactory() {
        private fun restrict(socket: Socket): Socket = (socket as SSLSocket).apply {
            enabledProtocols = supportedProtocols.filter { it == "TLSv1.3" || it == "TLSv1.2" }.toTypedArray()
        }

        override fun getDefaultCipherSuites() = delegate.defaultCipherSuites
        override fun getSupportedCipherSuites() = delegate.supportedCipherSuites
        override fun createSocket() = restrict(delegate.createSocket())
        override fun createSocket(socket: Socket, host: String, port: Int, autoClose: Boolean) =
            restrict(delegate.createSocket(socket, host, port, autoClose))
        override fun createSocket(host: String, port: Int) = restrict(delegate.createSocket(host, port))
        override fun createSocket(host: String, port: Int, local: InetAddress, localPort: Int) =
            restrict(delegate.createSocket(host, port, local, localPort))
        override fun createSocket(host: InetAddress, port: Int) = restrict(delegate.createSocket(host, port))
        override fun createSocket(host: InetAddress, port: Int, local: InetAddress, localPort: Int) =
            restrict(delegate.createSocket(host, port, local, localPort))
    }

    private fun request(state: JSONObject, action: String, input: JSONObject, authenticated: Boolean = true): JSONObject {
        if (authenticated) input.put("device", state.getString("id"))
        val connection = URI(state.getString("url") + PATH + action).toURL().openConnection(Proxy.NO_PROXY) as HttpsURLConnection
        try {
            connection.sslSocketFactory = ModernTls(tls(state, authenticated).socketFactory)
            Log.i(TAG, "Starting Endpoint $action authenticated=$authenticated")
            connection.instanceFollowRedirects = false
            connection.connectTimeout = 8000
            connection.readTimeout = 8000
            connection.useCaches = false
            connection.requestMethod = "POST"
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json")
            connection.outputStream.use { it.write(input.toString().toByteArray()) }
            val status = connection.responseCode
            Log.i(TAG, "Endpoint $action HTTP $status TLS cipher=${connection.cipherSuite} localCertificates=${connection.localCertificates?.size ?: 0}")
            if (status !in listOf(200, 204)) {
                connection.errorStream?.use { stream ->
                    val body = ByteArray(2048)
                    while (stream.read(body) > 0) Unit
                }
                throw HttpError(status, action)
            }
            if (status == 204) return JSONObject()
            return connection.inputStream.use { stream ->
                val output = java.io.ByteArrayOutputStream()
                val chunk = ByteArray(4096)
                while (true) {
                    val count = stream.read(chunk)
                    if (count == -1) break
                    check(output.size() + count <= 65536)
                    output.write(chunk, 0, count)
                }
                JSONObject(output.toString("UTF-8"))
            }
        } catch (error: Exception) {
            Log.e(TAG, "Endpoint $action failed: ${explain(error)}")
            if (error is SSLHandshakeException) logDiagnostic(error)
            throw error
        } finally { connection.disconnect() }
    }

    private fun inventory(state: JSONObject) = JSONObject()
        .put("name", state.optString("name").ifBlank { Build.MODEL.ifBlank { "Android" }.take(120) })
        .put("model", Build.MODEL.ifBlank { "Android" }.take(120))
        .put("manufacturer", Build.MANUFACTURER.ifBlank { "Unknown" }.take(120))
        .put("android", Build.VERSION.RELEASE.ifBlank { "Unknown" }.take(120))
        .put("patch", Build.VERSION.SECURITY_PATCH.ifBlank { "Unknown" }.take(120))
        .put("version", BuildConfig.VERSION_NAME)
        .put("apiLevel", Build.VERSION.SDK_INT)
        .put("owner", manager.isDeviceOwnerApp(context.packageName))
        .put("admin", manager.isAdminActive(admin))
        .put("screenCaptureDisabled", manager.getScreenCaptureDisabled(null))
        .put("capabilities", capabilities())
        .put("observed", reportableObservedPolicies(state))
        .put("users", managedUsers(state))
        .put("policies", policyReports(state))

    private fun detailedInventory(state: JSONObject): JSONObject {
        val categories = JSONObject()
        fun entry(category: String, id: String, value: Any?, source: String, unavailable: String? = null) {
            val rows = categories.optJSONArray(category) ?: JSONArray().also { categories.put(category, it) }
            val row = JSONObject().put("id", id).put("availability", if (unavailable == null) "available" else "unavailable")
                .put("source", source)
            if (unavailable == null) row.put("value", value ?: JSONObject.NULL) else row.put("reason", unavailable)
            rows.put(row)
        }
        fun safely(category: String, id: String, source: String, fallback: String, read: () -> Any?) {
            try { entry(category, id, read(), source) }
            catch (_: SecurityException) { entry(category, id, null, source, "Android denied access to this API.") }
            catch (_: UnsupportedOperationException) { entry(category, id, null, source, fallback) }
            catch (_: Exception) { entry(category, id, null, source, "API unavailable on this device or restricted by its OEM.") }
        }
        val pm = context.packageManager
        entry("Hardware", "manufacturer", Build.MANUFACTURER, "android.os.Build.MANUFACTURER")
        entry("Hardware", "model", Build.MODEL, "android.os.Build.MODEL")
        entry("Hardware", "device", Build.DEVICE, "android.os.Build.DEVICE")
        entry("Hardware", "supportedAbis", JSONArray(Build.SUPPORTED_ABIS.toList()), "android.os.Build.SUPPORTED_ABIS")
        entry("Hardware", "features", JSONArray(pm.systemAvailableFeatures.mapNotNull { it.name }.sorted()), "PackageManager.getSystemAvailableFeatures")
        safely("System", "androidRelease", "android.os.Build.VERSION.RELEASE", "Android version API unavailable.") { Build.VERSION.RELEASE }
        safely("System", "apiLevel", "android.os.Build.VERSION.SDK_INT", "Android API level unavailable.") { Build.VERSION.SDK_INT }
        safely("System", "securityPatch", "android.os.Build.VERSION.SECURITY_PATCH", "Security patch level not reported by the OS.") { Build.VERSION.SECURITY_PATCH }
        safely("System", "appVersion", "PackageManager.getPackageInfo", "Application version unavailable.") { BuildConfig.VERSION_NAME }
        safely("Security", "deviceOwner", "DevicePolicyManager.isDeviceOwnerApp", "Device Owner status unavailable.") { manager.isDeviceOwnerApp(context.packageName) }
        safely("Security", "activeAdmin", "DevicePolicyManager.isAdminActive", "Device Admin status unavailable.") { manager.isAdminActive(admin) }
        safely("Security", "screenCaptureDisabled", "DevicePolicyManager.getScreenCaptureDisabled", "Policy read requires Device Owner.") { manager.getScreenCaptureDisabled(admin) }
        safely("Security", "userRestrictionCount", "DevicePolicyManager.getUserRestrictions", "Restrictions are not readable in this management mode.") { manager.getUserRestrictions(admin).keySet().size }
        safely("Security", "shareLocationRestricted", "UserManager.hasUserRestriction", "Location sharing restriction is unavailable.") { userManager.hasUserRestriction(UserManager.DISALLOW_SHARE_LOCATION) }
        safely("Network", "active", "ConnectivityManager.getActiveNetwork", "Network state unavailable.") {
            val cm = context.getSystemService(ConnectivityManager::class.java)
            val network = cm.activeNetwork
            val caps = network?.let(cm::getNetworkCapabilities)
            JSONObject().put("connected", caps != null)
                .put("wifi", caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true)
                .put("cellular", caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true)
                .put("ethernet", caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true)
                .put("validated", caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true)
                .put("metered", caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false)
        }
        safely("Users", "managedUsers", "DevicePolicyManager.getSecondaryUsers / UserManager", "Secondary user enumeration requires supported Device Owner APIs.") { managedUsers(state) }
        safely("Applications", "installedPackages", "PackageManager.getInstalledPackages", "Package inventory is unavailable or visibility is restricted.") {
            @Suppress("DEPRECATION")
            val installed = if (Build.VERSION.SDK_INT >= 33) pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0))
                else pm.getInstalledPackages(0)
            JSONArray(installed.asSequence()
                .filter { it.applicationInfo != null }
                .map { p -> JSONObject().put("packageName", p.packageName).put("version", p.versionName ?: "")
                    .put("system", (p.applicationInfo!!.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0)
                    .put("enabled", p.applicationInfo!!.enabled) }
                .sortedBy { it.optString("packageName") }.toList())
        }
        safely("Certificates", "clientCertificate", "AndroidKeyStore certificate chain", "No enrolled certificate is stored.") {
            val cert = state.optString("cert").takeIf(String::isNotBlank)?.let { certificate(decode(it)) }
            if (cert == null) JSONObject().put("enrolled", false) else JSONObject().put("enrolled", true)
                .put("subject", cert.subjectX500Principal.name).put("issuer", cert.issuerX500Principal.name)
                .put("serial", cert.serialNumber.toString(16)).put("notBefore", cert.notBefore.time).put("notAfter", cert.notAfter.time)
                .put("sha256", MessageDigest.getInstance("SHA-256").digest(cert.encoded).joinToString("") { "%02X".format(it) })
                .put("extendedKeyUsage", JSONArray(cert.extendedKeyUsage ?: emptyList<String>()))
        }
        safely("Certificates", "trustedServerRoot", "Enrollment trust configuration", "Enrollment Root CA is not stored.") {
            val root = state.optString("root").takeIf(String::isNotBlank)?.let { certificate(decode(it)) }
            if (root == null) JSONObject().put("configured", false) else JSONObject().put("configured", true)
                .put("subject", root.subjectX500Principal.name).put("issuer", root.issuerX500Principal.name)
                .put("notAfter", root.notAfter.time)
                .put("sha256", MessageDigest.getInstance("SHA-256").digest(root.encoded).joinToString("") { "%02X".format(it) })
        }
        safely("Certificates", "deviceOwnerCaCertificates", "DevicePolicyManager.getInstalledCaCerts", "CA certificate enumeration requires supported Device Owner APIs.") {
            JSONArray(manager.getInstalledCaCerts(admin).map { encoded -> val cert = certificate(encoded)
                JSONObject().put("subject", cert.subjectX500Principal.name)
                .put("issuer", cert.issuerX500Principal.name).put("notAfter", cert.notAfter.time)
                .put("sha256", MessageDigest.getInstance("SHA-256").digest(cert.encoded).joinToString("") { "%02X".format(it) }) })
        }
        safely("Policies", "desired", "Encrypted Endpoint client state", "Policy state is unavailable.") {
            JSONObject(policyReports(state).toString()).apply { remove("wifiSsidPolicy"); remove("supportMessage"); remove("longSupportMessage") }
        }
        safely("Policies", "actual", "DevicePolicyManager public getters", "Actual policy state may be unavailable on this Android/OEM build.") {
            JSONObject(observedPolicies(state).toString()).apply { remove("supportMessage"); remove("longSupportMessage"); remove("deviceOwnerLockScreenInfo") }
        }
        safely("Capabilities", "supportedPolicies", "DevicePolicyManager and PackageManager feature checks", "Capability discovery is unavailable.") { capabilities() }
        entry("Diagnostics", "lastSync", if (state.optBoolean("offline")) "offline" else "online", "EndpointClient encrypted state")
        entry("Diagnostics", "lastError", state.optString("lastError").take(240), "EndpointClient sanitized status")
        return JSONObject().put("schemaVersion", 1).put("capturedAt", now()).put("apiLevel", Build.VERSION.SDK_INT).put("categories", categories)
    }

    private fun inventoryHash(json: JSONObject): String = MessageDigest.getInstance("SHA-256")
        .digest(json.toString().toByteArray()).joinToString("") { "%02X".format(it) }

    private fun capabilities(): JSONArray {
        val result = JSONArray()
        if (!manager.isDeviceOwnerApp(context.packageName) || !manager.isAdminActive(admin)) return result
        for (policy in listOf(
            "localManagementEnabled", "screenCaptureDisabled", "cameraDisabled", "keyguardDisabledFeatures", "passwordMinimumLength",
            "passwordMinimumLetters", "passwordMinimumNumeric", "passwordMinimumSymbols", "requiredPasswordComplexity",
            "passwordMinimumLowerCase", "passwordMinimumUpperCase", "passwordMinimumNonLetter", "passwordQuality",
            "passwordHistoryLength", "maximumTimeToLock", "passwordExpirationTimeout", "maximumFailedPasswordsForWipe",
            "requiredStrongAuthTimeout", "keyguardDisabled", "commonCriteriaModeEnabled",
            "applicationHidden", "packagesSuspended", "uninstallBlocked", "permissionGrant", "permissionPolicy",
            "defaultSmsApplication", "defaultDialerApplication", "accountManagementDisabled", "installExistingPackage",
            "enableSystemApp", "keepUninstalledPackages", "applicationRestrictions", "clearApplicationUserData",
            "backupServiceEnabled", "appFunctionsPolicy", "nearbyAppStreamingPolicy", "nearbyNotificationStreamingPolicy",
            "credentialManagerPolicy", "lockTaskPackages", "lockTaskFeatures",
            "globalProxy", "alwaysOnVpn", "wifiSsidPolicy", "bluetoothContactSharingDisabled",
            "preferentialNetworkServiceEnabled", "networkLoggingEnabled", "securityLoggingEnabled",
            "locationEnabled", "minimumRequiredWifiSecurityLevel", "meteredDataDisabledPackages", "configuredNetworksLockdown",
            "globalPrivateDnsMode", "installCaCertificate", "removeCaCertificate", "uninstallAllUserCaCertificates", "keyPairManagement",
            "timeZone", "autoTimeEnabled", "autoTimeZoneEnabled",
            "masterVolumeMuted", "usbDataSignalingEnabled", "systemSetting", "userRestriction",
            "userControlDisabledPackages", "permittedInputMethods", "permittedAccessibilityServices", "statusBarDisabled",
            "organizationName", "supportMessage", "organizationColor", "deviceOwnerLockScreenInfo", "longSupportMessage",
            "startUserSessionMessage", "endUserSessionMessage", "userManagement", "logoutEnabled", "systemUpdatePolicy",
            "lockNow", "reboot", "contentProtectionPolicy", "factoryReset"
        )) if (policySupported(policy)) result.put(policy)
        return result
    }

    private fun policySupported(policy: String): Boolean {
        if (!manager.isDeviceOwnerApp(context.packageName) || !manager.isAdminActive(admin)) return false
        return when (policy) {
            "cameraDisabled" -> Build.VERSION.SDK_INT >= 23 && context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)
            "bluetoothContactSharingDisabled" -> false // Profile-owner-only API.
            "defaultSmsApplication" -> Build.VERSION.SDK_INT >= 29 && context.packageManager.hasSystemFeature(PackageManager.FEATURE_TELEPHONY)
            "defaultDialerApplication" -> Build.VERSION.SDK_INT >= 34 && context.packageManager.hasSystemFeature(PackageManager.FEATURE_TELEPHONY)
            "localManagementEnabled" -> true
            "screenCaptureDisabled", "keyguardDisabledFeatures", "passwordMinimumLength", "passwordMinimumLetters",
            "passwordMinimumNumeric", "passwordMinimumSymbols", "passwordMinimumLowerCase", "passwordMinimumUpperCase",
            "passwordMinimumNonLetter", "passwordQuality", "passwordHistoryLength", "maximumTimeToLock",
            "passwordExpirationTimeout", "maximumFailedPasswordsForWipe", "applicationHidden", "uninstallBlocked",
            "globalProxy", "installCaCertificate", "removeCaCertificate", "uninstallAllUserCaCertificates",
            "userRestriction", "statusBarDisabled", "factoryReset", "organizationName", "supportMessage",
            "permittedInputMethods", "permittedAccessibilityServices", "keyguardDisabled", "lockNow",
            "enableSystemApp" -> Build.VERSION.SDK_INT >= 23
            "clearApplicationUserData", "keepUninstalledPackages" -> Build.VERSION.SDK_INT >= 28
            "locationEnabled", "configuredNetworksLockdown", "userControlDisabledPackages", "systemSetting" -> Build.VERSION.SDK_INT >= 30
            "timeZone" -> Build.VERSION.SDK_INT >= 28
            "requiredStrongAuthTimeout" -> Build.VERSION.SDK_INT >= 26
            "installExistingPackage", "masterVolumeMuted", "keyPairManagement" -> Build.VERSION.SDK_INT >= 28
            "permissionPolicy", "accountManagementDisabled",
            "networkLoggingEnabled" -> Build.VERSION.SDK_INT >= 26
            "applicationRestrictions" -> Build.VERSION.SDK_INT >= 23
            "backupServiceEnabled" -> Build.VERSION.SDK_INT >= 26
            "appFunctionsPolicy" -> Build.VERSION.SDK_INT >= 36
            "nearbyAppStreamingPolicy", "nearbyNotificationStreamingPolicy" -> Build.VERSION.SDK_INT >= 31
            "contentProtectionPolicy" -> Build.VERSION.SDK_INT >= 35
            "credentialManagerPolicy" -> Build.VERSION.SDK_INT >= 34
            "packagesSuspended", "alwaysOnVpn" -> Build.VERSION.SDK_INT >= 24
            "userManagement" -> Build.VERSION.SDK_INT >= 24 && UserManager.supportsMultipleUsers()
            "organizationColor", "securityLoggingEnabled" -> Build.VERSION.SDK_INT >= 24
            "systemUpdatePolicy" -> Build.VERSION.SDK_INT >= 23
            "lockTaskFeatures" -> Build.VERSION.SDK_INT >= 28
            "logoutEnabled", "startUserSessionMessage", "endUserSessionMessage" -> Build.VERSION.SDK_INT >= 28 && UserManager.supportsMultipleUsers()
            "commonCriteriaModeEnabled", "autoTimeEnabled", "autoTimeZoneEnabled" -> Build.VERSION.SDK_INT >= 30
            "lockTaskPackages", "permissionGrant" -> Build.VERSION.SDK_INT >= 23
            "usbDataSignalingEnabled" -> Build.VERSION.SDK_INT >= 31
            "requiredPasswordComplexity" -> Build.VERSION.SDK_INT >= 31
            "wifiSsidPolicy", "minimumRequiredWifiSecurityLevel" ->
                Build.VERSION.SDK_INT >= 33 && context.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI)
            "preferentialNetworkServiceEnabled" -> Build.VERSION.SDK_INT >= 31
            "reboot" -> Build.VERSION.SDK_INT >= 24
            "meteredDataDisabledPackages" -> Build.VERSION.SDK_INT >= 28
            "deviceOwnerLockScreenInfo", "longSupportMessage" -> Build.VERSION.SDK_INT >= 24
            "globalPrivateDnsMode" -> Build.VERSION.SDK_INT >= 29
            else -> false
        }
    }

    private fun policyReports(state: JSONObject): JSONObject =
        state.optJSONObject("policyStates")?.let { JSONObject(it.toString()) } ?: JSONObject()

    private fun observedPolicies(state: JSONObject): JSONObject {
        val result = JSONObject()
        if (!manager.isDeviceOwnerApp(context.packageName) || !manager.isAdminActive(admin)) return result
        fun put(key: String, value: Any?) { if (value != null) result.put(key, value) }
        put("localManagementEnabled", state.optBoolean("localManagementEnabled"))
        try { put("screenCaptureDisabled", manager.getScreenCaptureDisabled(admin)) } catch (_: Exception) { }
        try { put("cameraDisabled", manager.getCameraDisabled(admin)) } catch (_: Exception) { }
        try { put("organizationName", manager.getOrganizationName(admin)?.toString()) } catch (_: Exception) { }
        try { put("supportMessage", manager.getShortSupportMessage(admin)?.toString()) } catch (_: Exception) { }
        try { put("deviceOwnerLockScreenInfo", manager.getDeviceOwnerLockScreenInfo()?.toString()) } catch (_: Exception) { }
        try { put("longSupportMessage", manager.getLongSupportMessage(admin)?.toString()) } catch (_: Exception) { }
        try { put("systemUpdatePolicy", manager.getSystemUpdatePolicy()?.policyType) } catch (_: Exception) { }
        try { put("logoutEnabled", manager.isLogoutEnabled) } catch (_: Exception) { }
        try { put("passwordQuality", manager.getPasswordQuality(admin)) } catch (_: Exception) { }
        try { put("maximumFailedPasswordsForWipe", manager.getMaximumFailedPasswordsForWipe(admin)) } catch (_: Exception) { }
        try { put("requiredStrongAuthTimeout", manager.getRequiredStrongAuthTimeout(admin)) } catch (_: Exception) { }
        try { put("requiredPasswordComplexity", manager.getRequiredPasswordComplexity()) } catch (_: Exception) { }
        try { put("commonCriteriaModeEnabled", manager.isCommonCriteriaModeEnabled(admin)) } catch (_: Exception) { }
        try { put("autoTimeEnabled", manager.getAutoTimeEnabled(admin)) } catch (_: Exception) { }
        try { put("autoTimeZoneEnabled", manager.getAutoTimeZoneEnabled(admin)) } catch (_: Exception) { }
        try { put("masterVolumeMuted", manager.isMasterVolumeMuted(admin)) } catch (_: Exception) { }
        try { put("usbDataSignalingEnabled", manager.isUsbDataSignalingEnabled()) } catch (_: Exception) { }
        try { put("securityLoggingEnabled", manager.isSecurityLoggingEnabled(admin)) } catch (_: Exception) { }
        try { put("networkLoggingEnabled", manager.isNetworkLoggingEnabled(admin)) } catch (_: Exception) { }
        try { put("organizationColor", manager.getOrganizationColor(admin)) } catch (_: Exception) { }
        try { put("lockTaskFeatures", manager.getLockTaskFeatures(admin)) } catch (_: Exception) { }
        try { put("lockTaskPackages", JSONArray(manager.getLockTaskPackages(admin))) } catch (_: Exception) { }
        try { put("permittedInputMethods", manager.getPermittedInputMethods(admin)?.let(::JSONArray) ?: JSONObject.NULL) } catch (_: Exception) { }
        try { put("permittedAccessibilityServices", manager.getPermittedAccessibilityServices(admin)?.let(::JSONArray) ?: JSONObject.NULL) } catch (_: Exception) { }
        try { put("permissionPolicy", manager.getPermissionPolicy(admin)) } catch (_: Exception) { }
        try { put("alwaysOnVpn", JSONObject().put("packageName", manager.getAlwaysOnVpnPackage(admin))
            .put("lockdown", manager.isAlwaysOnVpnLockdownEnabled(admin)).put("allowlist", JSONArray(manager.getAlwaysOnVpnLockdownWhitelist(admin)))) } catch (_: Exception) { }
        val policyStates = state.optJSONObject("policyStates")
        fun desiredPackage(policy: String, field: String = "packageName"): String? =
            policyStates?.optJSONObject(policy)?.optJSONObject("desired")?.optString(field)?.takeIf(String::isNotBlank)
        try { desiredPackage("applicationHidden")?.let { put("applicationHidden", manager.isApplicationHidden(admin, it)) } } catch (_: Exception) { }
        try { desiredPackage("uninstallBlocked")?.let { put("uninstallBlocked", manager.isUninstallBlocked(admin, it)) } } catch (_: Exception) { }
        try {
            val requestedPackages = policyStates?.optJSONObject("packagesSuspended")?.optJSONObject("desired")?.optJSONArray("packages")
            if (requestedPackages != null) {
                val observed = JSONArray()
                for (index in 0 until requestedPackages.length()) {
                    val pkg = requestedPackages.optString(index)
                    if (pkg.isNotBlank()) observed.put(JSONObject().put("packageName", pkg).put("suspended", manager.isPackageSuspended(admin, pkg)))
                }
                put("packagesSuspended", observed)
            }
        } catch (_: Exception) { }
        try { put("shareLocationRestricted", userManager.hasUserRestriction(UserManager.DISALLOW_SHARE_LOCATION)) } catch (_: Exception) { }
        try { put("userRestrictionCount", manager.getUserRestrictions(admin).keySet().size) } catch (_: Exception) { }
        for ((key, read) in mapOf<String, () -> Any?>(
            "passwordMinimumLength" to { manager.getPasswordMinimumLength(admin) },
            "passwordMinimumLetters" to { manager.getPasswordMinimumLetters(admin) },
            "passwordMinimumNumeric" to { manager.getPasswordMinimumNumeric(admin) },
            "passwordMinimumSymbols" to { manager.getPasswordMinimumSymbols(admin) },
            "passwordHistoryLength" to { manager.getPasswordHistoryLength(admin) },
            "maximumTimeToLock" to { manager.getMaximumTimeToLock(admin) },
            "passwordExpirationTimeout" to { manager.getPasswordExpirationTimeout(admin) },
            "keyguardDisabledFeatures" to { manager.getKeyguardDisabledFeatures(admin) }
        )) try { put(key, read()) } catch (_: Exception) { }
        return result
    }

    private fun reportableObservedPolicies(state: JSONObject): JSONObject = observedPolicies(state).apply {
        // These are inventory facts, not catalog policy IDs; Endpoint v1 rejects unknown observed-policy keys.
        remove("shareLocationRestricted")
        remove("userRestrictionCount")
    }

    private fun managedUsers(state: JSONObject): JSONArray {
        val result = JSONArray()
        if (Build.VERSION.SDK_INT < 24 || !manager.isDeviceOwnerApp(context.packageName) || !UserManager.supportsMultipleUsers()) return result
        val foreground = Process.myUserHandle()
        val owned = try { manager.getSecondaryUsers(admin).toSet() } catch (_: Exception) { emptySet() }
        for (user in owned) try {
            result.put(JSONObject()
                .put("serial", userManager.getSerialNumberForUser(user))
                .put("name", "Android user ${userManager.getSerialNumberForUser(user)}")
                .put("running", userManager.isUserRunning(user))
                .put("unlocked", userManager.isUserUnlocked(user))
                .put("foreground", user == foreground)
                .put("ephemeral", JSONObject.NULL))
        } catch (_: Exception) { }
        return result
    }

    fun sync(): Boolean {
        val state = read() ?: return true
        try {
            check(now() + 120 >= state.optLong("seen"))
            val leaf = certificate(decode(state.getString("cert")))
            if (leaf.notAfter.time / 1000 - now() < 7 * DAY) {
                val renewed = request(state, "renew", JSONObject()).getString("cert")
                validateClientCertificate(state, renewed)
                state.put("cert", renewed)
                log(state, "Odnowienie certyfikatu")
                save(state)
            }
            val basic = inventory(state)
            val basicHash = inventoryHash(basic)
            val syncBody = JSONObject()
            if (state.optBoolean("legacySyncRequiresInventory") || state.optString("basicInventoryHash") != basicHash)
                syncBody.put("inventory", basic)
            val syncResponse = try { request(state, "sync", syncBody) }
            catch (error: HttpError) {
                if (error.status != 400 || syncBody.has("inventory")) throw error
                Log.i(TAG, "Endpoint server requires lightweight inventory on sync; retrying once with summary")
                val response = request(state, "sync", JSONObject().put("inventory", basic))
                state.put("legacySyncRequiresInventory", true)
                response
            }
            state.put("basicInventoryHash", basicHash)
            if (syncResponse.optBoolean("inventoryRequested")) {
                val detail = detailedInventory(state)
                request(state, "inventory", JSONObject().put("detailedInventory", detail).put("inventoryHash", inventoryHash(detail)))
                state.put("detailedInventoryHash", inventoryHash(detail)).put("detailedInventoryUpdated", now())
            }
            val commands = syncResponse.getJSONArray("commands")
            state.put("seen", maxOf(now(), state.optLong("seen"))).put("offline", false).put("rejected", false)
            state.remove("lastError")
            val journal = state.optJSONObject("journal") ?: JSONObject().also { state.put("journal", it) }
            val expired = journal.keys().asSequence().filter { journal.getJSONObject(it).getLong("expires") + 7 * DAY < now() }.toList()
            expired.forEach { journal.remove(it) }
            for (index in 0 until commands.length()) applyCommand(state, journal, commands.getJSONObject(index))
            for (id in journal.keys()) {
                val entry = journal.getJSONObject(id)
                if (entry.optBoolean("sent")) continue
                try {
                    request(state, "result", JSONObject().put("command", id)
                        .put("result", entry.optString("result", "interrupted")))
                } catch (e: HttpError) {
                    if (e.status !in listOf(404, 409)) throw e
                }
                entry.put("sent", true)
            }
            save(state)
            return true
        } catch (error: Exception) {
            val rejected = error is HttpError && error.status == 401
            state.put("lastError", explain(error))
            Log.e(TAG, "Endpoint sync failed: ${explain(error)}")
            if (generateSequence<Throwable>(error) { it.cause }.any { it is SSLHandshakeException }) logDiagnostic(error)
            if (!state.optBoolean("offline") || rejected != state.optBoolean("rejected"))
                log(state, if (rejected) "Odmowa dostępu" else "Utrata połączenia")
            state.put("offline", true).put("rejected", rejected)
            save(state)
            return false
        }
    }

    private fun signerKey(state: JSONObject) = KeyFactory.getInstance("EC").generatePublic(
        X509EncodedKeySpec(decode(state.getString("signer"))))

    private fun applyCommand(state: JSONObject, journal: JSONObject, envelope: JSONObject) {
        val payload = decode(envelope.getString("payload"))
        val valid = Signature.getInstance("SHA256withECDSA").run {
            initVerify(signerKey(state))
            update(payload)
            verify(decode(envelope.getString("signature")))
        }
        require(valid)
        val command = JSONObject(payload.toString(Charsets.UTF_8))
        val id = command.getString("id")
        val issued = command.getLong("issued")
        val expires = command.getLong("expires")
        require(uuid.matches(id) && command.getString("device") == state.getString("id") &&
            expires - issued in 1..DAY &&
            issued in (now() - DAY)..(now() + 120) && expires >= now())
        val policy = command.optString("policy", "screenCaptureDisabled")
        require(policy in setOf("localManagementEnabled", "screenCaptureDisabled", "cameraDisabled", "keyguardDisabledFeatures",
            "passwordMinimumLength", "passwordMinimumLetters", "passwordMinimumNumeric", "passwordMinimumSymbols",
            "passwordMinimumLowerCase", "passwordMinimumUpperCase", "passwordMinimumNonLetter", "passwordQuality",
            "passwordHistoryLength", "maximumTimeToLock", "passwordExpirationTimeout", "maximumFailedPasswordsForWipe",
            "requiredStrongAuthTimeout", "requiredPasswordComplexity", "keyguardDisabled", "commonCriteriaModeEnabled",
            "applicationHidden", "packagesSuspended", "uninstallBlocked", "permissionGrant",
            "permissionPolicy", "defaultSmsApplication", "defaultDialerApplication", "installExistingPackage", "enableSystemApp",
            "keepUninstalledPackages", "applicationRestrictions", "clearApplicationUserData", "backupServiceEnabled",
            "appFunctionsPolicy", "nearbyAppStreamingPolicy", "nearbyNotificationStreamingPolicy", "credentialManagerPolicy",
            "accountManagementDisabled", "lockTaskPackages", "lockTaskFeatures",
            "globalProxy", "alwaysOnVpn", "wifiSsidPolicy", "bluetoothContactSharingDisabled", "preferentialNetworkServiceEnabled", "networkLoggingEnabled",
            "locationEnabled", "minimumRequiredWifiSecurityLevel", "meteredDataDisabledPackages", "configuredNetworksLockdown", "globalPrivateDnsMode",
            "securityLoggingEnabled", "installCaCertificate", "removeCaCertificate", "uninstallAllUserCaCertificates", "keyPairManagement", "timeZone", "autoTimeEnabled",
            "autoTimeZoneEnabled", "masterVolumeMuted", "usbDataSignalingEnabled", "systemSetting", "userRestriction",
            "userControlDisabledPackages", "permittedInputMethods", "permittedAccessibilityServices", "statusBarDisabled",
            "organizationName", "supportMessage", "organizationColor", "deviceOwnerLockScreenInfo", "longSupportMessage",
            "startUserSessionMessage", "endUserSessionMessage", "userManagement", "logoutEnabled", "systemUpdatePolicy",
            "lockNow", "reboot", "contentProtectionPolicy", "factoryReset"))
        val value = if (command.has("value")) command.get("value") else command.getBoolean("disabled")
        if (journal.has(id)) return
        val entry = JSONObject().put("expires", expires).put("policy", policy).put("result", "pending")
        journal.put(id, entry)
        val policies = state.optJSONObject("policyStates") ?: JSONObject().also { state.put("policyStates", it) }
        val old = policies.optJSONObject(policy)
        val report = JSONObject().put("desired", value).put("status", "pending").put("updated", now())
        old?.opt("applied")?.let { report.put("applied", it) }
        policies.put(policy, report)
        if (policy == "screenCaptureDisabled" && value == true) state.put("managedScreenCapture", true)
        save(state) // Reserve execution durably before calling Android.
        val failure = try {
            check(manager.isDeviceOwnerApp(context.packageName) && manager.isAdminActive(admin))
            check(policySupported(policy)) { "Policy is not supported on this device." }
            applyDpmPolicy(policy, value, state)
            report.put("applied", value).put("status", "applied").put("updated", now()).remove("error")
            entry.put("result", "applied")
            if (policy == "screenCaptureDisabled") state.put("managedScreenCapture", value as Boolean)
            null
        } catch (error: Exception) {
            val detail = (error.message ?: error.javaClass.simpleName).replace(Regex("[\\r\\n]+"), " ").take(180)
            report.put("status", "error").put("error", detail).put("updated", now())
            entry.put("result", "denied")
            detail
        }
        policies.put(policy, report)
        log(state, "Polityka $policy · ${if (failure == null) "applied" else "error"}")
        save(state)
    }

    private fun applyDpmPolicy(policy: String, value: Any, state: JSONObject) {
        fun bool(key: String) = (value as JSONObject).getBoolean(key)
        fun text(key: String) = (value as JSONObject).getString(key)
        fun packages(key: String = "packages") = (when (value) {
            is JSONArray -> value
            is JSONObject -> value.getJSONArray(key)
            else -> throw IllegalArgumentException("Invalid package list.")
        }).let { list ->
            Array(list.length()) { index -> list.getString(index) }
        }
        when (policy) {
            "localManagementEnabled" -> state.put("localManagementEnabled", value as Boolean)
            "screenCaptureDisabled" -> manager.setScreenCaptureDisabled(admin, value as Boolean)
            "cameraDisabled" -> manager.setCameraDisabled(admin, value as Boolean)
            "keyguardDisabledFeatures" -> manager.setKeyguardDisabledFeatures(admin, value as Int)
            "passwordMinimumLength" -> manager.setPasswordMinimumLength(admin, value as Int)
            "passwordMinimumLetters" -> manager.setPasswordMinimumLetters(admin, value as Int)
            "passwordMinimumNumeric" -> manager.setPasswordMinimumNumeric(admin, value as Int)
            "passwordMinimumSymbols" -> manager.setPasswordMinimumSymbols(admin, value as Int)
            "passwordMinimumLowerCase" -> manager.setPasswordMinimumLowerCase(admin, value as Int)
            "passwordMinimumUpperCase" -> manager.setPasswordMinimumUpperCase(admin, value as Int)
            "passwordMinimumNonLetter" -> manager.setPasswordMinimumNonLetter(admin, value as Int)
            "passwordQuality" -> manager.setPasswordQuality(admin, value as Int)
            "maximumFailedPasswordsForWipe" -> manager.setMaximumFailedPasswordsForWipe(admin, value as Int)
            "requiredStrongAuthTimeout" -> manager.setRequiredStrongAuthTimeout(admin, (value as Number).toLong())
            "keyguardDisabled" -> manager.setKeyguardDisabled(admin, value as Boolean)
            "passwordHistoryLength" -> manager.setPasswordHistoryLength(admin, value as Int)
            "maximumTimeToLock" -> manager.setMaximumTimeToLock(admin, (value as Number).toLong())
            "passwordExpirationTimeout" -> manager.setPasswordExpirationTimeout(admin, (value as Number).toLong())
            "requiredPasswordComplexity" -> manager.setRequiredPasswordComplexity(value as Int)
            "commonCriteriaModeEnabled" -> manager.setCommonCriteriaModeEnabled(admin, value as Boolean)
            "applicationHidden" -> check(manager.setApplicationHidden(admin, text("packageName"), bool("hidden")))
            "packagesSuspended" -> {
                val failed = manager.setPackagesSuspended(admin, packages(), bool("suspended"))
                check(failed.isEmpty()) { "Some application packages were not changed." }
            }
            "uninstallBlocked" -> manager.setUninstallBlocked(admin, text("packageName"), bool("blocked"))
            "permissionGrant" -> {
                val grant = when (text("grantState")) {
                    "grant" -> DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED
                    "deny" -> DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED
                    else -> DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT
                }
                check(manager.setPermissionGrantState(admin, text("packageName"), text("permission"), grant))
            }
            "permissionPolicy" -> manager.setPermissionPolicy(admin, (value as Int).let {
                when (it) {
                    1 -> DevicePolicyManager.PERMISSION_POLICY_AUTO_GRANT
                    2 -> DevicePolicyManager.PERMISSION_POLICY_AUTO_DENY
                    else -> DevicePolicyManager.PERMISSION_POLICY_PROMPT
                }
            })
            "defaultSmsApplication" -> manager.setDefaultSmsApplication(admin, (value as JSONObject).getString("packageName"))
            "defaultDialerApplication" -> manager.setDefaultDialerApplication(text("packageName"))
            "installExistingPackage" -> check(manager.installExistingPackage(admin, text("packageName")))
            "enableSystemApp" -> manager.enableSystemApp(admin, text("packageName"))
            "keepUninstalledPackages" -> manager.setKeepUninstalledPackages(admin, packages("packages").toList())
            "applicationRestrictions" -> {
                val obj = value as JSONObject
                val bundle = android.os.Bundle()
                val restrictions = obj.getJSONObject("restrictions")
                for (key in restrictions.keys()) when (val item = restrictions.get(key)) {
                    is String -> bundle.putString(key, item)
                    is Boolean -> bundle.putBoolean(key, item)
                    is Int -> bundle.putInt(key, item)
                    is Long -> bundle.putLong(key, item)
                    is Double -> bundle.putDouble(key, item)
                    else -> throw IllegalArgumentException("Only scalar managed restrictions are supported.")
                }
                manager.setApplicationRestrictions(admin, obj.getString("packageName"), bundle)
            }
            "clearApplicationUserData" -> {
                val pkg = text("packageName")
                require(pkg != context.packageName) { "The Endpoint Manager cannot clear its own data." }
                val latch = CountDownLatch(1)
                var cleared = false
                manager.clearApplicationUserData(admin, pkg, context.mainExecutor) { _, success -> cleared = success; latch.countDown() }
                check(latch.await(60, TimeUnit.SECONDS) && cleared) { "Android did not confirm application data removal." }
            }
            "backupServiceEnabled" -> manager.setBackupServiceEnabled(admin, value as Boolean)
            "appFunctionsPolicy" -> manager.setAppFunctionsPolicy(value as Int)
            "nearbyAppStreamingPolicy" -> manager.setNearbyAppStreamingPolicy(value as Int)
            "nearbyNotificationStreamingPolicy" -> manager.setNearbyNotificationStreamingPolicy(value as Int)
            "credentialManagerPolicy" -> {
                val obj = value as JSONObject
                val mode = when (obj.getString("mode")) {
                    "allow" -> PackagePolicy.PACKAGE_POLICY_ALLOWLIST
                    "deny" -> PackagePolicy.PACKAGE_POLICY_BLOCKLIST
                    "unrestricted" -> PackagePolicy.PACKAGE_POLICY_BLOCKLIST
                    "allowPlusSystem" -> PackagePolicy.PACKAGE_POLICY_ALLOWLIST_AND_SYSTEM
                    else -> throw IllegalArgumentException("Invalid package policy mode.")
                }
                manager.setCredentialManagerPolicy(PackagePolicy(mode, packages("packages").toSet()))
            }
            "accountManagementDisabled" -> manager.setAccountManagementDisabled(admin, text("accountType"), bool("disabled"))
            "lockTaskPackages" -> manager.setLockTaskPackages(admin, packages("packages"))
            "lockTaskFeatures" -> manager.setLockTaskFeatures(admin, value as Int)
            "userControlDisabledPackages" -> manager.setUserControlDisabledPackages(admin, packages("packages").toList())
            "permittedInputMethods" -> check(manager.setPermittedInputMethods(admin, packages("packages").toList()))
            "permittedAccessibilityServices" -> check(manager.setPermittedAccessibilityServices(admin, packages("packages").toList()))
            "globalProxy" -> {
                val proxy = if (bool("enabled")) ProxyInfo.buildDirectProxy(text("host"), (value as JSONObject).getInt("port"),
                    (value as JSONObject).optString("exclusions").split(',').map(String::trim).filter(String::isNotEmpty)) else null
                manager.setRecommendedGlobalProxy(admin, proxy)
            }
            "alwaysOnVpn" -> {
                val obj = value as JSONObject
                if (!obj.getBoolean("enabled")) manager.setAlwaysOnVpnPackage(admin, null, false, emptySet())
                else manager.setAlwaysOnVpnPackage(admin, obj.getString("packageName"), obj.getBoolean("lockdown"),
                    packages("allowlist").toSet())
            }
            "bluetoothContactSharingDisabled" -> manager.setBluetoothContactSharingDisabled(admin, value as Boolean)
            "preferentialNetworkServiceEnabled" -> manager.setPreferentialNetworkServiceEnabled(value as Boolean)
            "locationEnabled" -> manager.setLocationEnabled(admin, value as Boolean)
            "minimumRequiredWifiSecurityLevel" -> manager.setMinimumRequiredWifiSecurityLevel(value as Int)
            "meteredDataDisabledPackages" -> check(manager.setMeteredDataDisabledPackages(admin, packages("packages").toList()).isEmpty())
            "configuredNetworksLockdown" -> manager.setConfiguredNetworksLockdownState(admin, value as Boolean)
            "globalPrivateDnsMode" -> {
                val obj = value as JSONObject
                val result = if (obj.getString("mode") == "opportunistic") manager.setGlobalPrivateDnsModeOpportunistic(admin)
                    else manager.setGlobalPrivateDnsModeSpecifiedHost(admin, obj.getString("host"))
                check(result == DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR) { "Android rejected the requested private DNS mode ($result)." }
            }
            "wifiSsidPolicy" -> {
                val obj = value as JSONObject
                if (obj.getString("mode") == "clear") {
                    manager.setWifiSsidPolicy(null)
                    return
                }
                val ssidPolicy = if (obj.getString("mode") == "allow") WifiSsidPolicy.WIFI_SSID_POLICY_TYPE_ALLOWLIST
                    else WifiSsidPolicy.WIFI_SSID_POLICY_TYPE_DENYLIST
                val ssids = packages("ssids").map { WifiSsid.fromBytes(it.toByteArray(Charsets.UTF_8)) }.toSet()
                manager.setWifiSsidPolicy(WifiSsidPolicy(ssidPolicy, ssids))
            }
            "networkLoggingEnabled" -> manager.setNetworkLoggingEnabled(admin, value as Boolean)
            "securityLoggingEnabled" -> manager.setSecurityLoggingEnabled(admin, value as Boolean)
            "installCaCertificate" -> {
                val cert = certificate(Base64.decode(value as String, Base64.DEFAULT))
                validateRoot(cert.encoded)
                check(manager.installCaCert(admin, cert.encoded))
            }
            "removeCaCertificate" -> {
                val cert = certificate(Base64.decode(value as String, Base64.DEFAULT))
                validateRoot(cert.encoded)
                manager.uninstallCaCert(admin, cert.encoded)
            }
            "uninstallAllUserCaCertificates" -> {
                check((value as JSONObject).getBoolean("acknowledged"))
                manager.uninstallAllUserCaCerts(admin)
            }
            "keyPairManagement" -> {
                val obj = value as JSONObject
                val alias = obj.getString("alias")
                check(alias.matches(Regex("[A-Za-z0-9._-]{1,80}")))
                when (obj.getString("action")) {
                    "generate" -> {
                        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_NONE).build()
                        val generated: AttestedKeyPair? = manager.generateKeyPair(admin, "EC", spec, 0)
                        check(generated != null) { "Android did not generate the requested key pair." }
                        state.put("lastGeneratedAlias", alias)
                    }
                    "remove" -> check(manager.removeKeyPair(admin, alias)) { "Android did not remove the key pair." }
                    else -> throw IllegalArgumentException("Unsupported key pair operation.")
                }
            }
            "timeZone" -> check(manager.setTimeZone(admin, value as String))
            "autoTimeEnabled" -> manager.setAutoTimeEnabled(admin, value as Boolean)
            "autoTimeZoneEnabled" -> manager.setAutoTimeZoneEnabled(admin, value as Boolean)
            "masterVolumeMuted" -> manager.setMasterVolumeMuted(admin, value as Boolean)
            "usbDataSignalingEnabled" -> manager.setUsbDataSignalingEnabled(value as Boolean)
            "systemSetting" -> manager.setSystemSetting(admin, text("key"), text("value"))
            "userRestriction" -> {
                val restriction = restriction(text("restriction"))
                if (bool("enabled")) manager.addUserRestriction(admin, restriction)
                else manager.clearUserRestriction(admin, restriction)
            }
            "statusBarDisabled" -> check(manager.setStatusBarDisabled(admin, value as Boolean))
            "organizationName" -> manager.setOrganizationName(admin, value as String)
            "supportMessage" -> manager.setShortSupportMessage(admin, value as String)
            "organizationColor" -> manager.setOrganizationColor(admin, value as Int)
            "deviceOwnerLockScreenInfo" -> manager.setDeviceOwnerLockScreenInfo(admin, value as String)
            "longSupportMessage" -> manager.setLongSupportMessage(admin, value as String)
            "startUserSessionMessage" -> manager.setStartUserSessionMessage(admin, value as String)
            "endUserSessionMessage" -> manager.setEndUserSessionMessage(admin, value as String)
            "systemUpdatePolicy" -> {
                val obj = value as JSONObject
                val policy = when (obj.getString("mode")) {
                    "automatic" -> SystemUpdatePolicy.createAutomaticInstallPolicy()
                    "postpone" -> SystemUpdatePolicy.createPostponeInstallPolicy()
                    "windowed" -> SystemUpdatePolicy.createWindowedInstallPolicy(obj.getInt("startMinute"), obj.getInt("endMinute"))
                    else -> throw IllegalArgumentException("Invalid system update mode.")
                }
                manager.setSystemUpdatePolicy(admin, policy)
            }
            "logoutEnabled" -> manager.setLogoutEnabled(admin, value as Boolean)
            "userManagement" -> manageUser(value as JSONObject, state)
            "lockNow" -> manager.lockNow()
            "reboot" -> manager.reboot(admin)
            "contentProtectionPolicy" -> manager.setContentProtectionPolicy(admin, value as Int)
            "factoryReset" -> {
                check((value as JSONObject).getBoolean("acknowledged"))
                if (Build.VERSION.SDK_INT >= 28) manager.wipeData(0, "Factory reset authorized by the TSM administrator")
                else manager.wipeData(0)
            }
            else -> throw IllegalArgumentException("Unsupported policy.")
        }
    }

    private fun manageUser(obj: JSONObject, state: JSONObject) {
        check(Build.VERSION.SDK_INT >= 24 && manager.isDeviceOwnerApp(context.packageName) && UserManager.supportsMultipleUsers())
        val action = obj.getString("action")
        val owned = manager.getSecondaryUsers(admin).toSet()
        fun user(): UserHandle {
            val handle = userManager.getUserForSerialNumber(obj.getLong("serial"))
                ?: throw IllegalArgumentException("The selected secondary user no longer exists.")
            require(handle in owned) { "The selected user is not managed by this Device Owner." }
            return handle
        }
        when (action) {
            "create" -> {
                val label = obj.getString("name").trim().take(64)
                require(label.isNotBlank())
                val affiliation = "TSM-" + state.getString("id")
                val affiliationIds = if (Build.VERSION.SDK_INT >= 26) manager.getAffiliationIds(admin).toMutableSet() else mutableSetOf()
                affiliationIds.add(affiliation)
                manager.setAffiliationIds(admin, affiliationIds)
                val extras = PersistableBundle().apply { putString("tsm_affiliation_id", affiliation) }
                val created = manager.createAndManageUser(admin, label, admin, extras,
                    if (obj.optBoolean("ephemeral")) DevicePolicyManager.MAKE_USER_EPHEMERAL else 0)
                    ?: throw IllegalStateException("Android could not create the user (device or OEM limit).")
                manager.setLogoutEnabled(admin, true)
                state.put("lastCreatedUserSerial", userManager.getSerialNumberForUser(created))
            }
            "start" -> check(manager.startUserInBackground(admin, user()) == UserManager.USER_OPERATION_SUCCESS) { "Android could not start the user." }
            "stop" -> check(manager.stopUser(admin, user()) == UserManager.USER_OPERATION_SUCCESS) { "Android could not stop the user." }
            "switch" -> {
                val target = user()
                check(manager.isLogoutEnabled) { "Enable the system logout control before switching users." }
                check(manager.switchUser(admin, target)) { "Android could not switch users." }
            }
            "remove" -> {
                val target = user()
                require(target != Process.myUserHandle()) { "The foreground user cannot be removed." }
                require(!userManager.isUserRunning(target)) { "Stop the selected user before removing it." }
                check(manager.removeUser(admin, target)) { "Android could not remove this user." }
            }
            else -> throw IllegalArgumentException("Unsupported user operation.")
        }
    }

    private fun restriction(name: String): String = when (name) {
        "no_add_user" -> UserManager.DISALLOW_ADD_USER
        "no_remove_user" -> UserManager.DISALLOW_REMOVE_USER
        "no_add_managed_profile" -> UserManager.DISALLOW_ADD_MANAGED_PROFILE
        "no_modify_accounts" -> UserManager.DISALLOW_MODIFY_ACCOUNTS
        "no_install_apps" -> UserManager.DISALLOW_INSTALL_APPS
        "no_uninstall_apps" -> UserManager.DISALLOW_UNINSTALL_APPS
        "no_install_unknown_sources" -> UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES
        "no_config_wifi" -> UserManager.DISALLOW_CONFIG_WIFI
        "no_config_bluetooth" -> UserManager.DISALLOW_CONFIG_BLUETOOTH
        "no_bluetooth" -> UserManager.DISALLOW_BLUETOOTH
        "no_usb_file_transfer" -> UserManager.DISALLOW_USB_FILE_TRANSFER
        "no_safe_boot" -> UserManager.DISALLOW_SAFE_BOOT
        "no_factory_reset" -> UserManager.DISALLOW_FACTORY_RESET
        "no_config_date_time" -> UserManager.DISALLOW_CONFIG_DATE_TIME
        "no_config_location" -> UserManager.DISALLOW_CONFIG_LOCATION
        "no_share_location" -> UserManager.DISALLOW_SHARE_LOCATION
        "no_config_mobile_networks" -> UserManager.DISALLOW_CONFIG_MOBILE_NETWORKS
        "no_cellular_2g" -> UserManager.DISALLOW_CELLULAR_2G
        "no_debugging_features" -> UserManager.DISALLOW_DEBUGGING_FEATURES
        "no_config_vpn" -> UserManager.DISALLOW_CONFIG_VPN
        "no_config_private_dns" -> UserManager.DISALLOW_CONFIG_PRIVATE_DNS
        "no_config_tethering" -> UserManager.DISALLOW_CONFIG_TETHERING
        "no_outgoing_calls" -> UserManager.DISALLOW_OUTGOING_CALLS
        "no_sms" -> UserManager.DISALLOW_SMS
        else -> throw IllegalArgumentException("Unsupported restriction.")
    }
}
