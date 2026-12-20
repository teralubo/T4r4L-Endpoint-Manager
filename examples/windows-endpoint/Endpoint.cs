using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.AspNetCore.Connections.Features;

record EndpointOptions(bool enabled = false, string address = "127.0.0.1", int port = 9443);
record EndpointInventory(string name, string manufacturer, string model, string android, string patch,
    string version, bool owner, bool admin, bool screenCaptureDisabled,
    string[]? capabilities = null, Dictionary<string, EndpointPolicyReport>? policies = null,
    Dictionary<string, JsonElement>? observed = null, EndpointManagedUser[]? users = null);
record EndpointRequest(string? token, string? key, string? proof, string? device, string? command,
    bool? disabled, string? result, EndpointInventory? inventory, string? policy = null,
    JsonElement? value = null, bool? confirm = null, JsonElement? detailedInventory = null,
    string? inventoryHash = null, EndpointPolicyOperation[]? operations = null);
record EndpointPolicyOperation(string policy, JsonElement value, bool confirm = false);
record EndpointCommand(string id, long issued, long expires, bool disabled, string payload, string signature,
    string? policy = null, JsonElement? value = null)
{
    public string? result { get; set; }
}
record EndpointPolicyReport(JsonElement desired, JsonElement? applied, string status, string? error, long updated);
record EndpointManagedUser(long serial, string name, bool running, bool unlocked, bool foreground, bool? ephemeral);
record EndpointPolicyDefinition(string id, string category, string label, string type, int minApi = 23, bool destructive = false);
record EndpointAudit(long time, string actor, string operation, string? device);
sealed class EndpointDevice
{
    public required string id { get; init; }
    public required string key { get; init; }
    public required string cert { get; set; }
    public string? nextCert { get; set; }
    public bool revoked { get; set; }
    public long seen { get; set; }
    public EndpointInventory? inventory { get; set; }
    public JsonElement? detailedInventory { get; set; }
    public string? inventoryHash { get; set; }
    public long inventoryUpdated { get; set; }
    public bool inventoryRequested { get; set; }
    public List<EndpointCommand> commands { get; init; } = [];
    public Dictionary<string, EndpointPolicyReport> policies { get; init; } = [];
}
sealed class EndpointState
{
    public Dictionary<string, long> tokens { get; init; } = [];
    public Dictionary<string, EndpointDevice> devices { get; init; } = [];
    public List<EndpointAudit> history { get; init; } = [];
    public HashSet<string> revokedCertificates { get; init; } = [];
}

sealed class Endpoint : IDisposable
{
    static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    static readonly EndpointPolicyDefinition[] PolicyCatalog =
    [
        new("localManagementEnabled", "Security", "Local management", "boolean"),
        new("screenCaptureDisabled", "Security", "Screen capture", "boolean"),
        new("cameraDisabled", "Security", "Camera", "boolean"),
        new("keyguardDisabled", "Security", "Disable keyguard", "boolean", 23, true),
        new("keyguardDisabledFeatures", "Security", "Keyguard features mask", "integer"),
        new("passwordMinimumLength", "Security", "Minimum password length", "integer"),
        new("passwordMinimumLetters", "Security", "Minimum letters", "integer"),
        new("passwordMinimumNumeric", "Security", "Minimum numeric characters", "integer"),
        new("passwordMinimumSymbols", "Security", "Minimum symbols", "integer"),
        new("passwordMinimumLowerCase", "Security", "Minimum lowercase password characters", "integer"),
        new("passwordMinimumUpperCase", "Security", "Minimum uppercase password characters", "integer"),
        new("passwordMinimumNonLetter", "Security", "Minimum non-letter password characters", "integer"),
        new("passwordQuality", "Security", "Password quality", "integer"),
        new("passwordHistoryLength", "Security", "Password history length", "integer"),
        new("maximumTimeToLock", "Security", "Maximum time to lock (ms)", "integer"),
        new("passwordExpirationTimeout", "Security", "Password expiration timeout (ms)", "integer"),
        new("maximumFailedPasswordsForWipe", "Security", "Failed passwords before wipe", "integer", 8, true),
        new("requiredStrongAuthTimeout", "Security", "Strong authentication timeout (ms)", "integer", 26),
        new("requiredPasswordComplexity", "Security", "Required password complexity", "integer", 31),
        new("commonCriteriaModeEnabled", "Security", "Common Criteria mode", "boolean", 30),
        new("applicationHidden", "Applications", "Hide application", "packageBoolean"),
        new("packagesSuspended", "Applications", "Suspend applications", "packageList"),
        new("uninstallBlocked", "Applications", "Block application uninstall", "packageBoolean"),
        new("permissionGrant", "Applications", "Runtime permission grant", "permission"),
        new("permissionPolicy", "Applications", "Runtime permission policy", "integer"),
        new("defaultSmsApplication", "Applications", "Default SMS application", "package", 29),
        new("accountManagementDisabled", "Applications", "Account type management", "account"),
        new("defaultDialerApplication", "Applications", "Default dialer application", "package", 34),
        new("installExistingPackage", "Applications", "Install existing package", "package", 28),
        new("enableSystemApp", "Applications", "Enable system application", "package"),
        new("keepUninstalledPackages", "Applications", "Keep uninstalled packages", "packageList", 28),
        new("applicationRestrictions", "Applications", "Managed application restrictions", "appRestrictions", 23),
        new("clearApplicationUserData", "Applications", "Clear application data", "package", 28, true),
        new("backupServiceEnabled", "Applications", "Device backup service", "boolean", 26),
        new("appFunctionsPolicy", "Applications", "App functions access", "integer", 36),
        new("nearbyAppStreamingPolicy", "Applications", "Nearby app streaming", "integer", 31),
        new("nearbyNotificationStreamingPolicy", "Applications", "Nearby notification streaming", "integer", 31),
        new("credentialManagerPolicy", "Applications", "Credential manager access", "packagePolicy", 34),
        new("lockTaskPackages", "Applications", "Lock task packages", "packageList"),
        new("lockTaskFeatures", "Applications", "Lock task feature mask", "integer", 28),
        new("globalProxy", "Network", "Global proxy", "proxy"),
        new("alwaysOnVpn", "Network", "Always-on VPN", "vpn", 24),
        new("wifiSsidPolicy", "Network", "Wi-Fi SSID policy", "ssidPolicy", 33),
        new("bluetoothContactSharingDisabled", "Network", "Bluetooth contact sharing", "boolean"),
        new("preferentialNetworkServiceEnabled", "Network", "Preferential network service", "boolean", 31),
        new("locationEnabled", "Network", "Location services", "boolean", 30, true),
        new("minimumRequiredWifiSecurityLevel", "Network", "Minimum Wi-Fi security level", "integer", 33, true),
        new("meteredDataDisabledPackages", "Network", "Block metered data for apps", "packageList", 28),
        new("configuredNetworksLockdown", "Network", "Protect admin-configured Wi-Fi", "boolean", 30),
        new("globalPrivateDnsMode", "Network", "Private DNS mode", "privateDns", 29, true),
        new("networkLoggingEnabled", "Network", "Network logging", "boolean", 26),
        new("securityLoggingEnabled", "Security", "Security logging", "boolean", 24),
        new("installCaCertificate", "Certificates", "Install CA certificate", "certificate"),
        new("removeCaCertificate", "Certificates", "Remove CA certificate", "certificate"),
        new("uninstallAllUserCaCertificates", "Certificates", "Remove all user CA certificates", "destructive", 23, true),
        new("keyPairManagement", "Certificates", "Device-generated key pair", "keyPair", 28),
        new("timeZone", "System", "Time zone", "string", 28),
        new("autoTimeEnabled", "System", "Automatic time", "boolean", 30),
        new("autoTimeZoneEnabled", "System", "Automatic time zone", "boolean", 30),
        new("masterVolumeMuted", "System", "Master volume muted", "boolean", 28),
        new("usbDataSignalingEnabled", "System", "USB data signaling", "boolean", 31),
        new("systemSetting", "System", "System setting", "setting", 28),
        new("userRestriction", "Restrictions", "User restriction", "restriction"),
        new("userControlDisabledPackages", "Restrictions", "Block user control of apps", "packageList", 30),
        new("permittedInputMethods", "Restrictions", "Permitted input methods", "packageList"),
        new("permittedAccessibilityServices", "Restrictions", "Permitted accessibility services", "packageList"),
        new("organizationName", "System", "Organization name", "text"),
        new("supportMessage", "System", "Lock-screen support message", "text"),
        new("statusBarDisabled", "Restrictions", "Status bar", "boolean"),
        new("userManagement", "Users", "Local Android users", "userManagement", 24),
        new("logoutEnabled", "Users", "System return-to-primary control", "boolean", 28, true),
        new("systemUpdatePolicy", "System", "System update schedule", "systemUpdatePolicy", 23),
        new("organizationColor", "System", "Organization color", "integer", 24),
        new("deviceOwnerLockScreenInfo", "System", "Device owner lock-screen information", "text"),
        new("longSupportMessage", "System", "Long support message", "text"),
        new("startUserSessionMessage", "Users", "User session start message", "text", 28),
        new("endUserSessionMessage", "Users", "User session end message", "text", 28),
        new("lockNow", "Security", "Lock device now", "destructive", 23, true),
        new("reboot", "System", "Reboot device", "destructive", 24, true),
        new("contentProtectionPolicy", "Security", "Content protection", "integer", 35),
        new("factoryReset", "Restrictions", "Factory reset", "destructive", 23, true)
    ];
    readonly object gate = new();
    readonly string statePath;
    readonly byte[] storageKey;
    readonly X509Certificate2 ca;
    readonly ECDsa signer;
    readonly X509Certificate2Collection tls = [];
    readonly X509Certificate2 leaf;
    readonly EndpointOptions options;
    readonly Func<bool> enabled;
    readonly PartitionedRateLimiter<string> rates = PartitionedRateLimiter.Create<string, string>(key =>
        RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = key == "enroll" ? 30 : 120,
            Window = TimeSpan.FromMinutes(1)
        }));
    const string DevicePath = "/api/endpoint/v1/device";
    const string AdminPath = "/api/endpoint/v1/admin";
    static long Now => DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    public static void ValidateConfiguration(EndpointOptions options, string data)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (options.port is < 1024 or > 65535 || !IPAddress.TryParse(options.address, out _))
            throw new InvalidOperationException("Invalid Endpoint listener settings.");
        var keys = Path.GetFullPath(Environment.GetEnvironmentVariable("TSM_ENDPOINT_KEYS")
            ?? throw new InvalidOperationException("TSM_ENDPOINT_KEYS is missing."));
        var dataPath = Path.GetFullPath(data);
        var relative = Path.GetRelativePath(dataPath, keys);
        if (!Path.IsPathRooted(relative) && relative != ".." && !relative.StartsWith(".." + Path.DirectorySeparatorChar))
            throw new InvalidOperationException("Endpoint keys must be outside the TSM data directory.");
        if (!Directory.Exists(keys)) throw new DirectoryNotFoundException("Endpoint key directory is missing.");
        var pfxPath = Environment.GetEnvironmentVariable("TSM_ENDPOINT_TLS_PFX")
            ?? throw new InvalidOperationException("TSM_ENDPOINT_TLS_PFX is missing.");
        var rootPath = Environment.GetEnvironmentVariable("TSM_ENDPOINT_TLS_ROOT")
            ?? throw new InvalidOperationException("TSM_ENDPOINT_TLS_ROOT is missing.");
        using var root = X509CertificateLoader.LoadCertificateFromFile(rootPath);
        if (root.NotBefore.ToUniversalTime() > DateTime.UtcNow || root.NotAfter.ToUniversalTime() <= DateTime.UtcNow)
            throw new CryptographicException("Endpoint TLS trust anchor is outside its validity period.");
        if (root.Extensions["2.5.29.19"] is not X509BasicConstraintsExtension { CertificateAuthority: true })
            throw new CryptographicException("Endpoint TLS trust anchor is not a CA.");
        var collection = X509CertificateLoader.LoadPkcs12CollectionFromFile(pfxPath,
            Environment.GetEnvironmentVariable("TSM_ENDPOINT_TLS_PASSWORD"), X509KeyStorageFlags.UserKeySet);
        var leaf = collection.Cast<X509Certificate2>().Single(c => c.HasPrivateKey);
        if (leaf.NotBefore.ToUniversalTime() > DateTime.UtcNow || leaf.NotAfter.ToUniversalTime() <= DateTime.UtcNow)
            throw new CryptographicException("Endpoint TLS certificate is outside its validity period.");
        var usage = leaf.Extensions["2.5.29.37"] as X509EnhancedKeyUsageExtension;
        if (usage?.EnhancedKeyUsages.Cast<Oid>().All(oid => oid.Value != "1.3.6.1.5.5.7.3.1") != false)
            throw new CryptographicException("Endpoint TLS certificate lacks server authentication usage.");
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        foreach (var cert in collection.Cast<X509Certificate2>().Where(c => c != leaf))
            chain.ChainPolicy.ExtraStore.Add(cert);
        if (!chain.Build(leaf) || chain.ChainElements.Count < 2)
            throw new CryptographicException("Endpoint TLS certificate chain is invalid.");
        var expected = IPAddress.Parse(options.address);
        var names = leaf.Extensions["2.5.29.17"]?.Format(false) ?? "";
        var addressMatches = names.Contains(expected.ToString(), StringComparison.OrdinalIgnoreCase);
        var dnsMatches = names.Contains("DNS Name=" + options.address, StringComparison.OrdinalIgnoreCase);
        if (!addressMatches && !dnsMatches) throw new CryptographicException("Endpoint TLS SAN does not match listener address.");
        foreach (var cert in collection) cert.Dispose();
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public Endpoint(EndpointOptions options, string data, Func<bool> enabled)
    {
        this.options = options;
        this.enabled = enabled;
        ValidateConfiguration(options, data);
        if (options.port is < 1024 or > 65535 || !IPAddress.TryParse(options.address, out _))
            throw new InvalidOperationException("Invalid Endpoint listener settings.");
        var keys = Path.GetFullPath(Environment.GetEnvironmentVariable("TSM_ENDPOINT_KEYS")
            ?? throw new InvalidOperationException("Set TSM_ENDPOINT_KEYS to an ACL-protected directory."));
        var dataPath = Path.GetFullPath(data);
        var keyLocation = Path.GetRelativePath(dataPath, keys);
        if (!keyLocation.StartsWith(".." + Path.DirectorySeparatorChar) && keyLocation != ".." &&
            !Path.IsPathRooted(keyLocation))
            throw new InvalidOperationException("Endpoint keys must be stored outside the data directory.");
        Directory.CreateDirectory(keys);
        statePath = Path.Combine(dataPath, "endpoint-v1.bin");
        tls = X509CertificateLoader.LoadPkcs12CollectionFromFile(
            Environment.GetEnvironmentVariable("TSM_ENDPOINT_TLS_PFX")
                ?? throw new InvalidOperationException("Set TSM_ENDPOINT_TLS_PFX."),
            Environment.GetEnvironmentVariable("TSM_ENDPOINT_TLS_PASSWORD"), X509KeyStorageFlags.UserKeySet);
        leaf = tls.Cast<X509Certificate2>().Single(c => c.HasPrivateKey);
        if (leaf.NotBefore.ToUniversalTime() > DateTime.UtcNow || leaf.NotAfter.ToUniversalTime() <= DateTime.UtcNow)
            throw new InvalidOperationException("The Endpoint HTTPS certificate is outside its validity period.");
        storageKey = KeyFile(keys, "storage", () => RandomNumberGenerator.GetBytes(32));
        var signerBytes = KeyFile(keys, "signer", () =>
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            return key.ExportPkcs8PrivateKey();
        });
        signer = ECDsa.Create();
        try { signer.ImportPkcs8PrivateKey(signerBytes, out _); }
        finally { CryptographicOperations.ZeroMemory(signerBytes); }
        var caBytes = KeyFile(keys, "issuer", CreateAuthority);
        try { ca = X509CertificateLoader.LoadPkcs12(caBytes, null, X509KeyStorageFlags.EphemeralKeySet); }
        finally { CryptographicOperations.ZeroMemory(caBytes); }
        if (File.Exists(statePath)) Load();
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    byte[] KeyFile(string directory, string name, Func<byte[]> create)
    {
        var path = Path.Combine(directory, name + ".dpapi");
        if (File.Exists(path)) return ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.CurrentUser);
        if (File.Exists(statePath)) throw new InvalidOperationException("Endpoint key missing for existing state.");
        var value = create();
        AtomicWrite(path, ProtectedData.Protect(value, null, DataProtectionScope.CurrentUser));
        return value;
    }

    static byte[] CreateAuthority()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=TSM Endpoint Device CA", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(5));
        return cert.Export(X509ContentType.Pkcs12);
    }

    public void Listen(KestrelServerOptions server) => server.Listen(IPAddress.Parse(options.address), options.port, listen =>
    {
        listen.Protocols = HttpProtocols.Http1;
        listen.UseHttps(https =>
        {
            https.ServerCertificate = leaf;
            https.ServerCertificateChain = new X509Certificate2Collection(tls.Cast<X509Certificate2>().Where(c => c != leaf).ToArray());
            https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
            https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
            https.ClientCertificateValidation = (cert, _, _) =>
            {
                using var chain = new X509Chain();
                var policy = chain.ChainPolicy;
                policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                policy.CustomTrustStore.Add(ca);
                policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));
                policy.RevocationMode = X509RevocationMode.NoCheck; // Registry checked on every authenticated request.
                policy.DisableCertificateDownloads = true;
                var accepted = chain.Build(cert) && chain.ChainElements.Count == 2;
                if (accepted)
                {
                    var fingerprint = Fingerprint(cert.RawData);
                    lock (gate)
                    {
                        var current = Load();
                        accepted = !current.revokedCertificates.Contains(fingerprint) &&
                            !current.devices.Values.Any(d => d.revoked && Fingerprint(d.cert) == fingerprint);
                    }
                }
                if (!accepted)
                    Console.Error.WriteLine($"Endpoint mTLS certificate rejected. Subject={cert.Subject} Thumbprint={cert.Thumbprint} Chain={string.Join(",", chain.ChainStatus.Select(s => s.Status))}");
                return accepted;
            };
        });
    });

    public bool OnDevicePort(HttpContext c) => enabled() && c.Request.IsHttps && c.Connection.LocalPort == options.port;

    public void MapAdmin(WebApplication app, Func<HttpContext, User?> current) =>
        app.MapPost(AdminPath + "/{action}", async (string action, HttpContext c) =>
        {
            if (!enabled()) return Results.NotFound();
            var user = current(c);
            if (user is null) return Results.Unauthorized();
            if (user.role != "Admin") return Results.StatusCode(403);
            return await Handle(c, action, user.id);
        });

    public async Task ServeDevice(HttpContext c)
    {
        var path = c.Request.Path;
        IResult result;
        if (!HttpMethods.IsPost(c.Request.Method) || !path.StartsWithSegments(DevicePath, out var remaining) ||
            remaining.Value is not ("/enroll" or "/sync" or "/inventory" or "/result" or "/renew"))
            result = Results.NotFound();
        else if (remaining.Value != "/enroll" && c.Connection.ClientCertificate is null)
        {
            Console.Error.WriteLine($"Endpoint mTLS certificate missing for {remaining.Value} from {c.Connection.RemoteIpAddress}.");
            result = Results.Unauthorized();
        }
        else
            result = await Handle(c, remaining.Value[1..], null);
        await result.ExecuteAsync(c);
    }

    async Task<IResult> Handle(HttpContext c, string action, string? admin)
    {
        c.Response.Headers.CacheControl = "no-store";
        if (!c.Request.HasJsonContentType()) return Results.StatusCode(415);
        var peer = c.Connection.ClientCertificate;
        var tls = c.Features.Get<ITlsHandshakeFeature>()?.Protocol.ToString() ?? "unknown";
        var fingerprint = peer?.GetCertHashString(HashAlgorithmName.SHA256);
        Console.Error.WriteLine($"Endpoint request {action} tls={tls} clientCertificate={(peer is null ? "none" : "present")}");
        var throttle = admin != null ? "admin:" + admin : action == "enroll" ? "enroll" : "device:" + c.Connection.RemoteIpAddress;
        using var rate = rates.AttemptAcquire(throttle);
        if (!rate.IsAcquired) return Results.StatusCode(429);
        try
        {
            var input = await JsonSerializer.DeserializeAsync<EndpointRequest>(c.Request.Body, Json, c.RequestAborted)
                ?? throw new JsonException();
            lock (gate)
            {
                var state = Load();
                var now = Now;
                if (admin != null) return Admin(state, input, action, admin, now);
                if (action == "enroll") return Enroll(state, input, now);
                var device = input.device is null ? null : state.devices.GetValueOrDefault(input.device);
                if (device is null || device.revoked || peer is null || peer.NotAfter.ToUniversalTime() <= DateTime.UtcNow ||
                    (Fingerprint(device.cert) != fingerprint && Fingerprint(device.nextCert) != fingerprint))
                    return Results.Unauthorized();
                if (Fingerprint(device.nextCert) == fingerprint)
                {
                    device.cert = device.nextCert!;
                    device.nextCert = null;
                    Audit(state, device.id, "certificate-activated", device.id, now);
                }
                return Device(state, device, input, action, now, peer);
            }
        }
        catch (Exception e) when (e is JsonException or FormatException or ArgumentException)
        {
            return Results.BadRequest();
        }
        catch (Microsoft.AspNetCore.Http.BadHttpRequestException e) { return Results.StatusCode(e.StatusCode); }
        catch (Exception e) when (e is IOException or CryptographicException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Endpoint request {action} failed: {e.GetType().Name}");
            return Results.StatusCode(503);
        }
    }

    IResult Admin(EndpointState state, EndpointRequest input, string action, string actor, long now)
    {
        if (action == "list")
            return Results.Json(new
            {
                devices = state.devices.Values.Select(d => new { d.id, d.revoked, d.seen, d.inventory,
                    inventoryAvailable = d.detailedInventory is not null, d.inventoryHash, d.inventoryUpdated, d.inventoryRequested,
                    online = !d.revoked && now - d.seen <= 1800,
                    commands = d.commands.Select(c => new { c.id, c.issued, c.expires, c.disabled,
                        policy = c.policy ?? "screenCaptureDisabled", value = c.value,
                        result = c.result ?? (c.expires < now ? "expired" : "pending") }), policies = d.policies }),
                history = state.history.TakeLast(200).Reverse(), policies = PolicyCatalog
            });
        if (action == "token")
        {
            foreach (var expired in state.tokens.Where(t => t.Value <= now).Select(t => t.Key).ToArray())
                state.tokens.Remove(expired);
            if (state.tokens.Count >= 30) return Results.StatusCode(409);
            var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            state.tokens.Add(TokenHash(token), now + 600);
            Audit(state, actor, action, null, now);
            Save(state);
            return Results.Json(new { token, expires = now + 600 });
        }
        if (input.device is null || !state.devices.TryGetValue(input.device, out var device)) return Results.NotFound();
        if (action == "inventory")
            return device.revoked ? Results.NotFound() : Results.Json(new
            {
                inventory = device.detailedInventory,
                hash = device.inventoryHash,
                updated = device.inventoryUpdated,
                requested = device.inventoryRequested
            });
        if (action == "inventory-refresh")
        {
            if (device.revoked) return Results.Conflict();
            device.inventoryRequested = true;
            Audit(state, actor, "inventory-refresh-requested", device.id, now);
            Save(state);
            return Results.NoContent();
        }
        if (action == "revoke")
        {
            if (device.revoked) return Results.NoContent();
            device.revoked = true;
            state.revokedCertificates.Add(Fingerprint(device.cert)!);
            if (device.nextCert is not null) state.revokedCertificates.Add(Fingerprint(device.nextCert)!);
            foreach (var pending in device.commands.Where(c => c.result is null && c.expires >= now))
                pending.result = "cancelled";
        }
        else if (action == "remove")
        {
            state.revokedCertificates.Add(Fingerprint(device.cert)!);
            if (device.nextCert is not null) state.revokedCertificates.Add(Fingerprint(device.nextCert)!);
            foreach (var pending in device.commands.Where(c => c.result is null && c.expires >= now))
            {
                pending.result = "cancelled";
                Audit(state, actor, "command-cancelled-on-remove", device.id, now);
            }
            state.devices.Remove(device.id);
            Audit(state, actor, "device-removed", device.id, now);
            Save(state);
            return Results.NoContent();
        }
        else if (action == "policy" && !device.revoked)
        {
            var policyName = input.policy ?? "screenCaptureDisabled";
            var value = input.value ?? (input.disabled is bool legacy
                ? JsonSerializer.SerializeToElement(legacy, Json)
                : default);
            if (value.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null || !QueuePolicy(device, policyName, value, input.confirm == true, now))
                return Results.BadRequest();
        }
        else if (action is "validate-batch" or "batch" && !device.revoked)
        {
            var operations = input.operations;
            var conflicts = ValidateBatch(device, operations, out var invalid);
            if (invalid is not null) return Results.BadRequest(new { error = invalid });
            if (action == "validate-batch") return Results.Json(new { valid = conflicts.Count == 0, conflicts });
            if (conflicts.Count > 0) return Results.Conflict(new { conflicts });
            if (operations is not { Length: > 0 and <= 50 } ||
                device.commands.Count(c => c.expires >= now - 86400 * 7) + operations.Length > 100)
                return Results.StatusCode(409);
            foreach (var operation in operations)
                if (!QueuePolicy(device, operation.policy, operation.value, operation.confirm, now)) return Results.BadRequest();
            Audit(state, actor, "policy-batch", device.id, now);
            Save(state);
            return Results.NoContent();
        }
        else return Results.BadRequest();
        Audit(state, actor, action, device.id, now);
        Save(state);
        return Results.NoContent();
    }

    bool QueuePolicy(EndpointDevice device, string policyName, JsonElement value, bool confirm, long now)
    {
        if (value.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null || !ValidatePolicy(policyName, value, confirm)) return false;
        device.commands.RemoveAll(c => c.expires < now - 86400 * 7);
        if (device.commands.Count >= 100) return false;
        var id = Guid.NewGuid().ToString("D");
        var payload = JsonSerializer.SerializeToUtf8Bytes(new { id, device = device.id, issued = now,
            expires = now + 86400, policy = policyName, value }, Json);
        var signature = signer.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        foreach (var old in device.commands.Where(c => c.result is null && c.expires >= now && c.policy == policyName))
            old.result = "superseded";
        var disabled = policyName == "screenCaptureDisabled" && value.ValueKind == JsonValueKind.True;
        device.commands.Add(new(id, now, now + 86400, disabled, Convert.ToBase64String(payload),
            Convert.ToBase64String(signature), policyName, value.Clone()));
        var applied = device.policies.GetValueOrDefault(policyName)?.applied;
        device.policies[policyName] = new(value.Clone(), applied, "pending", null, now);
        return true;
    }

    List<string> ValidateBatch(EndpointDevice device, EndpointPolicyOperation[]? operations, out string? invalid)
    {
        invalid = null;
        if (operations is not { Length: > 0 and <= 50 }) { invalid = "Batch must contain 1–50 policies."; return []; }
        if (operations.Select(o => o.policy).Distinct(StringComparer.Ordinal).Count() != operations.Length)
        { invalid = "A policy may appear only once in a batch."; return []; }
        if (operations.Any(o => !ValidatePolicy(o.policy, o.value, o.confirm)))
        { invalid = "A policy value is invalid or lacks required confirmation."; return []; }
        var values = device.policies.ToDictionary(pair => pair.Key, pair => pair.Value.desired);
        foreach (var operation in operations) values[operation.policy] = operation.value;
        var conflicts = new List<string>();
        if (values.TryGetValue("requiredPasswordComplexity", out var complexity) && complexity.ValueKind == JsonValueKind.Number && complexity.GetInt32() > 0 &&
            values.Any(pair => pair.Key is "passwordQuality" or "passwordMinimumLength" or "passwordMinimumLetters" or "passwordMinimumNumeric" or
                "passwordMinimumSymbols" or "passwordMinimumLowerCase" or "passwordMinimumUpperCase" or "passwordMinimumNonLetter" &&
                pair.Value.ValueKind == JsonValueKind.Number && pair.Value.GetInt32() > 0))
            conflicts.Add("Android password complexity conflicts with legacy password quality/minimum policies.");
        if (values.TryGetValue("alwaysOnVpn", out var vpn) && vpn.ValueKind == JsonValueKind.Object && vpn.TryGetProperty("enabled", out var vpnEnabled) &&
            vpnEnabled.ValueKind == JsonValueKind.True && vpn.TryGetProperty("lockdown", out var lockdown) && lockdown.ValueKind == JsonValueKind.True &&
            values.TryGetValue("userRestriction", out var restriction) && restriction.ValueKind == JsonValueKind.Object &&
            restriction.TryGetProperty("restriction", out var restrictionName) && restrictionName.GetString() == "no_config_vpn" &&
            restriction.TryGetProperty("enabled", out var restrictionEnabled) && restrictionEnabled.ValueKind == JsonValueKind.True)
            conflicts.Add("VPN lockdown conflicts with the no_config_vpn user restriction.");
        return conflicts;
    }

    static bool ValidatePolicy(string name, JsonElement value, bool confirmed)
    {
        var definition = PolicyCatalog.SingleOrDefault(p => p.id == name);
        if (definition is null || value.GetRawText().Length > 90000) return false;
        if (RequiresConfirmation(name, value, definition) && !confirmed) return false;
        static bool Text(JsonElement obj, string property, int max = 120) =>
            obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(property, out var item) &&
            item.ValueKind == JsonValueKind.String && item.GetString() is { Length: > 0 } text &&
            text.Length <= max && !text.Any(char.IsControl);
        static bool Bool(JsonElement obj, string property) =>
            obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(property, out var item) &&
            item.ValueKind is JsonValueKind.True or JsonValueKind.False;
        static bool Package(JsonElement obj) => Text(obj, "packageName", 255) &&
            System.Text.RegularExpressions.Regex.IsMatch(obj.GetProperty("packageName").GetString()!,
                "^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$");
        try
        {
            return definition.type switch
            {
                "boolean" => value.ValueKind is JsonValueKind.True or JsonValueKind.False,
                "integer" => value.TryGetInt32(out var number) && number >= 0 && number <=
                    (name == "passwordMinimumLength" || name.StartsWith("passwordMinimum", StringComparison.Ordinal) ? 16 :
                     name == "requiredPasswordComplexity" ? 4 : name == "passwordHistoryLength" ? 50 :
                     name == "permissionPolicy" ? 2 : int.MaxValue) && (name switch
                     {
                         "passwordQuality" => number is 0 or 32768 or 65536 or 131072 or 196608 or 262144 or 327680 or 393216,
                         "appFunctionsPolicy" or "contentProtectionPolicy" => number <= 2,
                         "nearbyAppStreamingPolicy" or "nearbyNotificationStreamingPolicy" or "minimumRequiredWifiSecurityLevel" => number <= 3,
                         _ => true
                     }),
                "text" => value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 and <= 120 } && !value.GetString()!.Any(char.IsControl),
                "string" => value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 and <= 64 } zone &&
                    System.Text.RegularExpressions.Regex.IsMatch(zone, "^[A-Za-z0-9_+/-]+$"),
                "packageBoolean" => Package(value) && Bool(value, name == "applicationHidden" ? "hidden" :
                    name == "uninstallBlocked" ? "blocked" : "suspended"),
                "package" => Text(value, "packageName", 255) && System.Text.RegularExpressions.Regex.IsMatch(
                    value.GetProperty("packageName").GetString()!, "^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$"),
                "account" => Text(value, "accountType", 255) && Bool(value, "disabled"),
                "privateDns" => Text(value, "mode", 16) && value.GetProperty("mode").GetString() is "opportunistic" or "specified" &&
                    (value.GetProperty("mode").GetString() == "opportunistic" || Text(value, "host", 253) &&
                     System.Text.RegularExpressions.Regex.IsMatch(value.GetProperty("host").GetString()!, "^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")),
                "packagePolicy" => Text(value, "mode", 16) && value.GetProperty("mode").GetString() is "allow" or "deny" or "unrestricted" or "allowPlusSystem" &&
                    value.TryGetProperty("packages", out var policyPackages) && policyPackages.ValueKind == JsonValueKind.Array &&
                    policyPackages.GetArrayLength() <= 100 && policyPackages.EnumerateArray().All(item => item.ValueKind == JsonValueKind.String &&
                        System.Text.RegularExpressions.Regex.IsMatch(item.GetString()!, "^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")),
                "appRestrictions" => Package(value) && value.TryGetProperty("restrictions", out var restrictions) &&
                    restrictions.ValueKind == JsonValueKind.Object && restrictions.EnumerateObject().Count() <= 64 &&
                    restrictions.EnumerateObject().All(item => item.Name.Length is > 0 and <= 80 && !item.Name.Any(char.IsControl) &&
                        item.Value.ValueKind is JsonValueKind.String or JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False),
                "userManagement" => ValidateUserManagement(value),
                "keyPair" => ValidateKeyPair(value),
                "systemUpdatePolicy" => Text(value, "mode", 16) && value.GetProperty("mode").GetString() is "automatic" or "windowed" or "postpone" &&
                    (value.GetProperty("mode").GetString() != "windowed" ||
                     value.TryGetProperty("startMinute", out var start) && start.TryGetInt32(out var startMinute) && startMinute is >= 0 and < 1440 &&
                     value.TryGetProperty("endMinute", out var end) && end.TryGetInt32(out var endMinute) && endMinute is >= 0 and < 1440 && startMinute != endMinute),
                "packageList" when name == "lockTaskPackages" => value.ValueKind == JsonValueKind.Array &&
                    value.GetArrayLength() <= 100 && value.EnumerateArray().All(item => item.ValueKind == JsonValueKind.String &&
                        System.Text.RegularExpressions.Regex.IsMatch(item.GetString()!, "^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")),
                "packageList" when name == "userControlDisabledPackages" => value.ValueKind == JsonValueKind.Array &&
                    value.GetArrayLength() <= 100 && value.EnumerateArray().All(item => item.ValueKind == JsonValueKind.String &&
                        System.Text.RegularExpressions.Regex.IsMatch(item.GetString()!, "^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")),
                "packageList" when name is "permittedInputMethods" or "permittedAccessibilityServices" =>
                    value.ValueKind == JsonValueKind.Array && value.GetArrayLength() <= 100 && value.EnumerateArray().All(item =>
                        item.ValueKind == JsonValueKind.String && System.Text.RegularExpressions.Regex.IsMatch(item.GetString()!,
                            "^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")),
                "packageList" when name is "keepUninstalledPackages" or "meteredDataDisabledPackages" =>
                    value.ValueKind == JsonValueKind.Array && value.GetArrayLength() <= 100 && value.EnumerateArray().All(item =>
                        item.ValueKind == JsonValueKind.String && System.Text.RegularExpressions.Regex.IsMatch(item.GetString()!,
                            "^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")),
                "packageList" => value.ValueKind == JsonValueKind.Object && Bool(value, "suspended") &&
                    value.TryGetProperty("packages", out var packages) && packages.ValueKind == JsonValueKind.Array &&
                    packages.GetArrayLength() is > 0 and <= 100 && packages.EnumerateArray().All(item =>
                        item.ValueKind == JsonValueKind.String && System.Text.RegularExpressions.Regex.IsMatch(item.GetString()!,
                            "^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")),
                "permission" => Package(value) && Text(value, "permission", 180) &&
                    Text(value, "grantState", 16) && value.GetProperty("grantState").GetString() is "grant" or "deny" or "default",
                "proxy" => Bool(value, "enabled") && (!value.GetProperty("enabled").GetBoolean() ||
                    (Text(value, "host", 253) && value.TryGetProperty("port", out var port) && port.TryGetInt32(out var p) && p is > 0 and <= 65535 &&
                     (!value.TryGetProperty("exclusions", out var exclusions) || exclusions.ValueKind == JsonValueKind.String && exclusions.GetString()!.Length <= 1024))),
                "vpn" => Bool(value, "enabled") && (!value.GetProperty("enabled").GetBoolean() ||
                    (Package(value) && Bool(value, "lockdown") && value.TryGetProperty("allowlist", out var allow) &&
                     allow.ValueKind == JsonValueKind.Array && allow.GetArrayLength() <= 100)),
                "ssidPolicy" => value.ValueKind == JsonValueKind.Object && Text(value, "mode", 8) &&
                    (value.GetProperty("mode").GetString() == "clear" || value.GetProperty("mode").GetString() is "allow" or "deny") &&
                    value.TryGetProperty("ssids", out var ssids) && ssids.ValueKind == JsonValueKind.Array &&
                    ssids.GetArrayLength() <= 100 && (value.GetProperty("mode").GetString() == "clear" || ssids.GetArrayLength() > 0) && ssids.EnumerateArray().All(item =>
                        item.ValueKind == JsonValueKind.String && item.GetString()!.Length is > 0 and <= 32 && !item.GetString()!.Any(char.IsControl)),
                "restriction" => Text(value, "restriction", 80) && Bool(value, "enabled") &&
                    AllowedRestrictions.Contains(value.GetProperty("restriction").GetString()!),
                "setting" => Text(value, "key", 80) && Text(value, "value", 120) &&
                    AllowedSystemSettings.Contains(value.GetProperty("key").GetString()!),
                "certificate" => value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 and <= 90000 } encoded &&
                    ValidCa(encoded),
                "destructive" => Bool(value, "acknowledged") && value.GetProperty("acknowledged").GetBoolean(),
                _ => false
            };
        }
        catch (Exception e) when (e is InvalidOperationException or KeyNotFoundException or FormatException or CryptographicException)
        { return false; }
    }

    static bool RequiresConfirmation(string name, JsonElement value, EndpointPolicyDefinition definition) =>
        definition.destructive || name == "userManagement" && value.ValueKind == JsonValueKind.Object &&
            value.TryGetProperty("action", out var action) && action.ValueKind == JsonValueKind.String &&
            action.GetString() is "create" or "remove" or "stop" or "switch" ||
        name == "keyPairManagement" && value.ValueKind == JsonValueKind.Object &&
            value.TryGetProperty("action", out var keyAction) && keyAction.ValueKind == JsonValueKind.String && keyAction.GetString() == "remove" ||
        name == "alwaysOnVpn" && value.ValueKind == JsonValueKind.Object && BoolProperty(value, "enabled") && BoolProperty(value, "lockdown") ||
        name == "globalProxy" && value.ValueKind == JsonValueKind.Object && BoolProperty(value, "enabled") ||
        name == "globalPrivateDnsMode" && value.ValueKind == JsonValueKind.Object &&
            value.TryGetProperty("mode", out var dnsMode) && dnsMode.ValueKind == JsonValueKind.String && dnsMode.GetString() == "specified" ||
        name == "userRestriction" && value.ValueKind == JsonValueKind.Object && BoolProperty(value, "enabled") &&
            value.TryGetProperty("restriction", out var restriction) && restriction.ValueKind == JsonValueKind.String &&
            restriction.GetString() is "no_config_wifi" or "no_config_vpn" or "no_config_mobile_networks";

    static bool BoolProperty(JsonElement value, string name) => value.TryGetProperty(name, out var item) &&
        item.ValueKind == JsonValueKind.True;

    static bool ValidateUserManagement(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Object || !value.TryGetProperty("action", out var action) ||
            action.ValueKind != JsonValueKind.String) return false;
        return action.GetString() switch
        {
            "create" => value.TryGetProperty("name", out var name) && name.ValueKind == JsonValueKind.String &&
                name.GetString() is { Length: > 0 and <= 64 } label && !label.Any(char.IsControl) &&
                (!value.TryGetProperty("ephemeral", out var ephemeral) || ephemeral.ValueKind is JsonValueKind.True or JsonValueKind.False),
            "remove" or "start" or "stop" or "switch" => value.TryGetProperty("serial", out var serial) &&
                serial.TryGetInt64(out var number) && number > 0,
            _ => false
        };
    }

    static bool ValidateKeyPair(JsonElement value) => value.ValueKind == JsonValueKind.Object &&
        value.TryGetProperty("action", out var action) && action.ValueKind == JsonValueKind.String &&
        action.GetString() is "generate" or "remove" && value.TryGetProperty("alias", out var alias) &&
        alias.ValueKind == JsonValueKind.String && alias.GetString() is { Length: > 1 and <= 64 } text &&
        System.Text.RegularExpressions.Regex.IsMatch(text, "^[A-Za-z0-9_.-]+$");

    static readonly HashSet<string> AllowedRestrictions = new(StringComparer.Ordinal)
    {
        "no_add_user", "no_remove_user", "no_add_managed_profile", "no_modify_accounts", "no_install_apps",
        "no_uninstall_apps", "no_install_unknown_sources", "no_config_wifi", "no_config_bluetooth",
        "no_bluetooth", "no_usb_file_transfer", "no_safe_boot", "no_factory_reset",
        "no_config_date_time", "no_config_location", "no_share_location",
        "no_config_mobile_networks", "no_cellular_2g", "no_debugging_features", "no_config_vpn",
        "no_config_private_dns", "no_config_tethering", "no_outgoing_calls", "no_sms"
    };

    static readonly HashSet<string> AllowedSystemSettings = new(StringComparer.Ordinal)
    { "screen_brightness", "screen_off_timeout", "accelerometer_rotation", "font_scale" };

    static bool ValidCa(string encoded)
    {
        try
        {
            var bytes = Convert.FromBase64String(encoded);
            var pem = Encoding.ASCII.GetString(bytes);
            using var cert = pem.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal)
                ? X509Certificate2.CreateFromPem(pem)
                : X509CertificateLoader.LoadCertificate(bytes);
            return cert.NotBefore.ToUniversalTime() <= DateTime.UtcNow && cert.NotAfter.ToUniversalTime() > DateTime.UtcNow &&
                cert.Extensions["2.5.29.19"] is X509BasicConstraintsExtension { CertificateAuthority: true };
        }
        catch (Exception e) when (e is FormatException or CryptographicException) { return false; }
    }

    static bool JsonEqual(JsonElement left, JsonElement right) =>
        JsonSerializer.Serialize(left, Json) == JsonSerializer.Serialize(right, Json);

    static bool ContainsSensitiveInventoryKey(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
            foreach (var property in element.EnumerateObject())
            {
                var name = property.Name.Replace("_", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal);
                if (name.Equals("password", StringComparison.OrdinalIgnoreCase) || name.Equals("passwordvalue", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains("privatekey", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains("credential", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains("token", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains("secret", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains("message", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("ssid", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains("macaddress", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains("ipaddress", StringComparison.OrdinalIgnoreCase) ||
                    ContainsSensitiveInventoryKey(property.Value)) return true;
            }
        else if (element.ValueKind == JsonValueKind.Array)
            return element.EnumerateArray().Any(ContainsSensitiveInventoryKey);
        return false;
    }

    IResult Enroll(EndpointState state, EndpointRequest input, long now)
    {
        if (input.token is not { Length: 64 } token || input.key is not { Length: <= 256 } key ||
            input.proof is not { Length: <= 160 } proof ||
            !state.tokens.TryGetValue(TokenHash(token), out var expires) || expires <= now)
            return Results.Unauthorized();
        if (state.devices.Count >= 100) return Results.StatusCode(409);
        var spki = Convert.FromBase64String(key);
        using var publicKey = ECDsa.Create();
        try
        {
            publicKey.ImportSubjectPublicKeyInfo(spki, out var size);
            if (size != spki.Length || Convert.ToBase64String(publicKey.ExportSubjectPublicKeyInfo()) != key ||
                publicKey.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
                !publicKey.VerifyData(Encoding.ASCII.GetBytes("TSM-ENDPOINT-ENROLL-V1:" + token),
                    Convert.FromBase64String(proof), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
                return Results.Unauthorized();
        }
        catch (CryptographicException) { return Results.BadRequest(); }
        if (state.devices.Values.Any(d => !d.revoked && d.key == key)) return Results.Conflict();
        var id = Guid.NewGuid().ToString("D");
        var cert = Issue(id, key);
        state.tokens.Remove(TokenHash(token));
        state.devices.Add(id, new() { id = id, key = key, cert = cert, inventoryRequested = true });
        Audit(state, id, "enrolled", id, now);
        Save(state);
        return Results.Json(new { id, cert, ca = Convert.ToBase64String(ca.RawData),
            signer = Convert.ToBase64String(signer.ExportSubjectPublicKeyInfo()) });
    }

    IResult Device(EndpointState state, EndpointDevice device, EndpointRequest input, string action, long now, X509Certificate2 peer)
    {
        if (action == "sync")
        {
            if (input.inventory is { } inventory)
            {
                if (new[] { inventory.name, inventory.manufacturer, inventory.model, inventory.android, inventory.patch, inventory.version }
                    .Any(s => string.IsNullOrWhiteSpace(s) || s.Length > 120 || s.Any(char.IsControl)) ||
                    inventory.capabilities is { Length: > 256 } || inventory.capabilities?.Any(name => !PolicyCatalog.Any(p => p.id == name)) == true ||
                    inventory.observed is { Count: > 256 } || inventory.observed?.Any(pair => !PolicyCatalog.Any(p => p.id == pair.Key) ||
                        pair.Value.GetRawText().Length > 4096) == true || inventory.users is { Length: > 64 } ||
                    inventory.users?.Any(user => user.serial <= 0 || string.IsNullOrWhiteSpace(user.name) || user.name.Length > 64 ||
                        user.name.Any(char.IsControl)) == true || inventory.users?.Select(user => user.serial).Distinct().Count() != inventory.users?.Length)
                    return Results.BadRequest();
                device.inventory = inventory.capabilities is { Length: <= 256 }
                    ? inventory with { capabilities = inventory.capabilities.Distinct(StringComparer.Ordinal).ToArray() }
                    : inventory;
                if (inventory.policies is not null)
                    foreach (var (name, report) in inventory.policies.Take(128))
                    {
                        if (!PolicyCatalog.Any(p => p.id == name) || !device.policies.TryGetValue(name, out var desired) ||
                            !JsonEqual(desired.desired, report.desired) || report.status is not ("pending" or "applied" or "error")) continue;
                        if (report.error?.Length > 240 || report.error?.Any(char.IsControl) == true) continue;
                        device.policies[name] = new(desired.desired, report.applied, report.status, report.error, report.updated);
                    }
            }
            device.seen = now;
            Save(state);
            return Results.Json(new { commands = device.commands.Where(c => c.result is null && c.expires >= now),
                inventoryRequested = device.inventoryRequested });
        }
        if (action == "inventory")
        {
            if (input.detailedInventory is not { } detail || detail.ValueKind != JsonValueKind.Object || detail.GetRawText().Length > 1_000_000 ||
                input.inventoryHash is not { Length: 64 } hash || !System.Text.RegularExpressions.Regex.IsMatch(hash, "^[A-Fa-f0-9]{64}$") ||
                !detail.TryGetProperty("categories", out var categories) || categories.ValueKind != JsonValueKind.Object ||
                categories.EnumerateObject().Count() > 16 || ContainsSensitiveInventoryKey(detail)) return Results.BadRequest();
            var actualHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(detail.GetRawText())));
            if (!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(hash), Convert.FromHexString(actualHash))) return Results.BadRequest();
            device.detailedInventory = detail.Clone();
            device.inventoryHash = actualHash;
            device.inventoryUpdated = now;
            device.inventoryRequested = false;
            Save(state);
            return Results.NoContent();
        }
        if (action == "result")
        {
            if (input.result is not ("applied" or "denied" or "interrupted")) return Results.BadRequest();
            var command = device.commands.Find(c => c.id == input.command);
            if (command is null) return Results.NotFound();
            if (command.result != input.result && command.result is not (null or "superseded")) return Results.Conflict();
            if (command.result != input.result)
            {
                command.result = input.result;
                var policyName = command.policy ?? "screenCaptureDisabled";
                if (device.policies.TryGetValue(policyName, out var policy))
                    device.policies[policyName] = input.result == "applied"
                        ? new(policy.desired, command.value ?? JsonSerializer.SerializeToElement(command.disabled, Json), "applied", null, now)
                        : new(policy.desired, policy.applied, "error", "Android nie zastosował polecenia.", now);
                Audit(state, device.id, "result-" + input.result, device.id, now);
            }
            Save(state);
            return Results.NoContent();
        }
        if (action != "renew") return Results.NotFound();
        if (peer.NotAfter.ToUniversalTime() > DateTime.UtcNow.AddDays(10)) return Results.Conflict();
        if (device.nextCert != null)
        {
            using var pending = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(device.nextCert));
            if (pending.NotAfter.ToUniversalTime() <= DateTime.UtcNow) device.nextCert = null;
        }
        if (device.nextCert == null)
        {
            device.nextCert = Issue(device.id, device.key);
            Audit(state, device.id, "certificate-renewed", device.id, now);
        }
        Save(state);
        return Results.Json(new { cert = device.nextCert });
    }

    string Issue(string device, string key)
    {
        var publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(Convert.FromBase64String(key), out _);
        var request = new CertificateRequest(new X500DistinguishedName("CN=" + device), publicKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.2") }, true));
        using var cert = request.Create(ca, DateTimeOffset.UtcNow.AddMinutes(-2),
            DateTimeOffset.UtcNow.AddDays(30), RandomNumberGenerator.GetBytes(16));
        return Convert.ToBase64String(cert.RawData);
    }

    static string? Fingerprint(string? cert) =>
        cert == null ? null : Fingerprint(Convert.FromBase64String(cert));
    static string Fingerprint(ReadOnlySpan<byte> cert) => Convert.ToHexString(SHA256.HashData(cert));
    static string TokenHash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
    static void Audit(EndpointState state, string actor, string operation, string? device, long now)
    {
        state.history.Add(new(now, actor, operation, device));
        if (state.history.Count > 2000) state.history.RemoveAt(0);
    }

    EndpointState Load()
    {
        if (!File.Exists(statePath)) return new();
        var bytes = File.ReadAllBytes(statePath);
        if (bytes.Length < 28) throw new CryptographicException();
        var plain = new byte[bytes.Length - 28];
        using var aes = new AesGcm(storageKey, 16);
        try
        {
            aes.Decrypt(bytes.AsSpan(0, 12), bytes.AsSpan(28), bytes.AsSpan(12, 16), plain, "TSM-ENDPOINT-V1"u8);
            return JsonSerializer.Deserialize<EndpointState>(plain, Json) ?? throw new CryptographicException();
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    void Save(EndpointState state)
    {
        var plain = JsonSerializer.SerializeToUtf8Bytes(state, Json);
        var bytes = new byte[plain.Length + 28];
        RandomNumberGenerator.Fill(bytes.AsSpan(0, 12));
        using var aes = new AesGcm(storageKey, 16);
        try
        {
            aes.Encrypt(bytes.AsSpan(0, 12), plain, bytes.AsSpan(28), bytes.AsSpan(12, 16), "TSM-ENDPOINT-V1"u8);
            AtomicWrite(statePath, bytes);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    static void AtomicWrite(string path, byte[] bytes)
    {
        using (var file = new FileStream(path + ".new", FileMode.Create, FileAccess.Write, FileShare.None))
        {
            file.Write(bytes);
            file.Flush(true);
        }
        File.Move(path + ".new", path, true);
    }

    public void Dispose()
    {
        foreach (var cert in tls) cert.Dispose();
        ca.Dispose();
        signer.Dispose();
        rates.Dispose();
        CryptographicOperations.ZeroMemory(storageKey);
    }
}
