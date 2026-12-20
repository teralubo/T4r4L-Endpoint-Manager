using System.Net;
using System.Security.Cryptography;
using System.Text;

if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows DPAPI is required.");
var adminKey = Environment.GetEnvironmentVariable("ENDPOINT_EXAMPLE_ADMIN_KEY");
if (adminKey is null || adminKey.Length != 64 || !adminKey.All(Uri.IsHexDigit))
    throw new InvalidOperationException("Set ENDPOINT_EXAMPLE_ADMIN_KEY to 32 random bytes encoded as hex.");
var expected = Encoding.ASCII.GetBytes(adminKey);
var address = Environment.GetEnvironmentVariable("ENDPOINT_EXAMPLE_ADDRESS") ?? "127.0.0.1";
var data = Path.GetFullPath("state");
Directory.CreateDirectory(data);
using var endpoint = new Endpoint(new EndpointOptions(true, address, 9443), data, () => true);
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(server =>
{
    endpoint.Listen(server);
    server.Listen(IPAddress.Loopback, 9444);
});
await using var app = builder.Build();
app.Use(async (context, next) =>
{
    if (endpoint.OnDevicePort(context)) await endpoint.ServeDevice(context);
    else await next();
});
endpoint.MapAdmin(app, context =>
{
    if (context.Connection.LocalPort != 9444 || context.Connection.RemoteIpAddress is not { } remote ||
        !IPAddress.IsLoopback(remote)) return null;
    var authorization = context.Request.Headers.Authorization.ToString();
    if (!authorization.StartsWith("Bearer ", StringComparison.Ordinal)) return null;
    var supplied = Encoding.ASCII.GetBytes(authorization[7..]);
    return CryptographicOperations.FixedTimeEquals(supplied, expected) ? new User("local", "Admin") : null;
});
await app.RunAsync();

record User(string id, string role);
