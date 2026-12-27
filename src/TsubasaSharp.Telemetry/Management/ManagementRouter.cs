using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.Telemetry.Internal;

namespace TsubasaSharp.Telemetry.Management;

/// <summary>
/// Protocol-neutral management router covering the upstream tsubasa-tun control paths
/// (<c>/v1/users</c>, <c>/v1/flows</c>, <c>/v1/reload</c>) and the yamabiko-style control plane
/// (<c>/</c>, <c>/status</c>, <c>/switch</c>, <c>/flows</c>, <c>/flows/cut</c>, <c>/config</c>,
/// <c>/quit</c>), plus the metrics exposition at <c>/metrics</c>, liveness at <c>/healthz</c> and an
/// additive readiness probe at <c>/readyz</c>. It does no socket work itself: the same router
/// runs behind <see cref="ManagementHost"/> or any other transport. Every route passes the
/// local guard: a loopback peer or Unix socket, a loopback Host, no cross-site Fetch metadata
/// and no non-loopback Origin. The router never logs request headers or bodies, and responses
/// carry only fixed strings, numbers and the fields product hooks supply.
/// </summary>
public sealed partial class ManagementRouter
{
    private const string TextPlain = "text/plain; charset=utf-8";
    private const string JsonContentType = "application/json";
    private const string JsonUtf8ContentType = "application/json; charset=utf-8";
    private const string NoConfigMessage = "no config file (yamabiko was started without -config)";
    private const string NoPeersReloadMessage = "the server was started without -peers: it has no clients of their own to read";

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly ManagementState state;
    private readonly ManagementOptions options;
    private readonly SemaphoreSlim reloadGate = new(1, 1);
    private readonly List<Route> routes = new();
    private int quitRequested;

    /// <summary>Creates a router over the product state hooks.</summary>
    public ManagementRouter(ManagementState state, ManagementOptions? options = null)
    {
        this.state = state ?? throw new ArgumentNullException(nameof(state));
        this.options = options ?? new ManagementOptions();
        if (this.options.MaxBodyBytes <= 0) throw new ArgumentOutOfRangeException(nameof(options), "MaxBodyBytes must be positive.");
        if (this.options.MaxErrorMessageLength <= 0) throw new ArgumentOutOfRangeException(nameof(options), "MaxErrorMessageLength must be positive.");
    }

    /// <summary>The options this router enforces.</summary>
    public ManagementOptions Options => options;

    /// <summary>
    /// Registers a product-specific route. Custom routes are matched before the built-in ones
    /// (by method and exact path) and, like every route, sit behind the local guard.
    /// </summary>
    public ManagementRouter Map(string method, string path, Func<ManagementRequest, CancellationToken, Task<ManagementResponse>> handler)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(method);
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(handler);
        if (path[0] != '/') throw new ArgumentException("Management route paths must start with '/'.", nameof(path));
        routes.Add(new Route(method.ToUpperInvariant(), path, handler));
        return this;
    }

    /// <summary>Registers a GET product route.</summary>
    public ManagementRouter MapGet(string path, Func<ManagementRequest, CancellationToken, Task<ManagementResponse>> handler) => Map("GET", path, handler);

    /// <summary>Registers a POST product route.</summary>
    public ManagementRouter MapPost(string path, Func<ManagementRequest, CancellationToken, Task<ManagementResponse>> handler) => Map("POST", path, handler);

    /// <summary>
    /// Handles one request. Never throws for hook failures: a <see cref="ManagementHookException"/>
    /// becomes its status with a sanitized single-line message, an unexpected exception a generic
    /// 500, and a cancelled request a 503.
    /// </summary>
    public async Task<ManagementResponse> HandleAsync(ManagementRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ManagementResponse response;
        try
        {
            ManagementResponse? blocked = Guard(request);
            if (blocked is not null)
            {
                response = blocked;
            }
            else if (request.Body is not null && request.Body.Length > options.MaxBodyBytes)
            {
                response = Text(413, "request body exceeds " + options.MaxBodyBytes.ToString(CultureInfo.InvariantCulture) + " bytes\n");
            }
            else
            {
                response = await DispatchAsync(request, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (ManagementHookException ex)
        {
            response = Text(NormalizeStatus(ex.StatusCode), SanitizeMessage(ex.Message) + "\n");
        }
        catch (OperationCanceledException)
        {
            response = Text(503, "request cancelled\n");
        }
        catch (Exception)
        {
            response = Text(500, "internal error\n");
        }
        return WithGuardHeaders(response);
    }

    /// <summary>
    /// Checks the control-plane guard for a request without running any hook. Returns null when
    /// the request may proceed, otherwise the 403 response to send. Exposed for transports that
    /// want to refuse before reading a body.
    /// </summary>
    public ManagementResponse? Guard(ManagementRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!request.ViaUnixSocket && request.RemoteAddress is not null && !IPAddress.IsLoopback(request.RemoteAddress))
            return Text(403, "control plane is loopback-only\n");
        if (!IsLoopbackAuthority(request.Header("Host")))
            return Text(403, "control plane requires a loopback host\n");
        string? fetchSite = request.Header("Sec-Fetch-Site");
        if (fetchSite is not null && fetchSite.Equals("cross-site", StringComparison.OrdinalIgnoreCase))
            return Text(403, "cross-site request blocked\n");
        string? origin = request.Header("Origin");
        if (!string.IsNullOrEmpty(origin) && !IsLoopbackOrigin(origin))
            return Text(403, "cross-origin request blocked\n");
        return null;
    }

    /// <summary>True when <paramref name="authority"/> names localhost or a loopback address, optionally with a port.</summary>
    public static bool IsLoopbackAuthority(string? authority)
    {
        if (string.IsNullOrWhiteSpace(authority)) return false;
        string text = authority.Trim();
        if (text.IndexOfAny(['/', '?', '#', '@', '\\']) >= 0) return false;
        if (text[0] == '[')
        {
            int end = text.IndexOf(']');
            if (end < 0) return false;
            string inner = text[1..end];
            string rest = text[(end + 1)..];
            if (rest.Length > 0 && (rest[0] != ':' || !IsPort(rest[1..]))) return false;
            return IPAddress.TryParse(inner, out IPAddress? bracketed) && IPAddress.IsLoopback(bracketed);
        }
        int firstColon = text.IndexOf(':');
        int lastColon = text.LastIndexOf(':');
        string hostname;
        if (firstColon >= 0 && firstColon == lastColon)
        {
            if (!IsPort(text[(lastColon + 1)..])) return false;
            hostname = text[..lastColon];
        }
        else
        {
            if (firstColon != lastColon) return false;
            hostname = text;
        }
        if (hostname.Equals("localhost", StringComparison.OrdinalIgnoreCase)) return true;
        return IPAddress.TryParse(hostname, out IPAddress? address) && IPAddress.IsLoopback(address);
    }

    /// <summary>True when <paramref name="origin"/> is an absolute http(s) origin whose host is localhost or a loopback address and which carries no userinfo.</summary>
    public static bool IsLoopbackOrigin(string? origin)
    {
        if (string.IsNullOrWhiteSpace(origin)) return false;
        if (!Uri.TryCreate(origin.Trim(), UriKind.Absolute, out Uri? uri)) return false;
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps) return false;
        if (!string.IsNullOrEmpty(uri.UserInfo)) return false;
        if (uri.HostNameType == UriHostNameType.IPv4 || uri.HostNameType == UriHostNameType.IPv6)
            return IPAddress.TryParse(uri.DnsSafeHost, out IPAddress? address) && IPAddress.IsLoopback(address);
        return uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase);
    }

    private async Task<ManagementResponse> DispatchAsync(ManagementRequest request, CancellationToken ct)
    {
        string method = (request.Method ?? "").ToUpperInvariant();
        string path = request.Path ?? "";
        foreach (Route route in routes)
        {
            if (route.Method == method && route.Path == path)
                return await route.Handler(request, ct).ConfigureAwait(false);
        }
        switch (path)
        {
            case "/healthz":
                return Health(request, alive: true);
            case "/readyz":
                return Health(request, alive: false);
            case "/metrics":
                return Metrics(request);
            case "/":
                return Root(request);
            case "/status":
                return Status(request);
            case "/v1/users":
                return Users(request);
            case "/v1/flows":
                return TunFlows(request);
            case "/v1/about":
                return About(request);
            case "/v1/logs":
                return await LogsAsync(request, ct).ConfigureAwait(false);
            case "/v1/settings":
                return await SettingsAsync(request, ct).ConfigureAwait(false);
            case "/v1/reload":
                return await ReloadAsync(request, ct).ConfigureAwait(false);
            case "/switch":
                return await SwitchAsync(request, ct).ConfigureAwait(false);
            case "/flows":
                return YamabikoFlows(request);
            case "/flows/cut":
                return await CutFlowsAsync(request, ct).ConfigureAwait(false);
            case "/config":
                return await ConfigAsync(request, ct).ConfigureAwait(false);
            case "/quit":
                return Quit(request);
            default:
                return Text(404, "404 page not found\n");
        }
    }

    private static bool IsRead(ManagementRequest request)
    {
        string method = (request.Method ?? "").ToUpperInvariant();
        return method is "GET" or "HEAD";
    }

    private ManagementResponse Health(ManagementRequest request, bool alive)
    {
        if (!IsRead(request)) return MethodNotAllowed("GET");
        HealthReport report = state.Health?.Invoke() ?? HealthReport.Healthy;
        bool ok = alive ? report.Live : report.Ready;
        if (request.WantsJson())
            return Json(ok ? 200 : 503, report.ToJson() + "\n", charset: true);
        string body = alive ? (ok ? "ok\n" : "not live\n") : (ok ? "ready\n" : "not ready\n");
        return Text(ok ? 200 : 503, body);
    }

    private ManagementResponse Metrics(ManagementRequest request)
    {
        if (!IsRead(request)) return MethodNotAllowed("GET");
        TelemetrySnapshot snapshot = state.Snapshot?.Invoke() ?? TelemetrySnapshot.Empty;
        IReadOnlyList<HopStatus>? hops = state.Hops?.Invoke();
        return Text(200, TelemetryExposition.Prometheus(snapshot, hops), TelemetryExposition.PrometheusContentType);
    }

    private ManagementResponse Root(ManagementRequest request)
    {
        if (!IsRead(request)) return MethodNotAllowed("GET");
        if (state.Status is not null)
        {
            YamabikoStatus? status = state.Status();
            if (status is not null) return Json(200, ManagementJson.Status(status), charset: true);
        }
        TelemetrySnapshot snapshot = state.Snapshot?.Invoke() ?? TelemetrySnapshot.Empty;
        return Json(200, TelemetryExposition.SnapshotJson(snapshot, state.Hops?.Invoke()));
    }

    private ManagementResponse Status(ManagementRequest request)
    {
        if (!IsRead(request)) return MethodNotAllowed("GET");
        YamabikoStatus? status = state.Status?.Invoke();
        if (status is null) return Text(404, "status is not available\n");
        return Json(200, ManagementJson.Status(status), charset: true);
    }

    private ManagementResponse Users(ManagementRequest request)
    {
        if (!IsRead(request)) return MethodNotAllowed("GET");
        if (state.Users is null) return Text(404, "no user accounting is available\n");
        return Json(200, ManagementJson.Users(state.Users()));
    }

    private ManagementResponse TunFlows(ManagementRequest request)
    {
        if (!IsRead(request)) return MethodNotAllowed("GET");
        if (state.Flows is null) return Text(404, "no flow accounting is available\n");
        return Json(200, ManagementJson.Flows(state.Flows()));
    }

    private async Task<ManagementResponse> ReloadAsync(ManagementRequest request, CancellationToken ct)
    {
        if (!string.Equals((request.Method ?? "").ToUpperInvariant(), "POST", StringComparison.Ordinal))
            return MethodNotAllowed("POST");
        Func<CancellationToken, Task<ClientReloadResult>>? reload = state.ReloadAsync;
        if (reload is null) return ReloadError(400, NoPeersReloadMessage);
        try
        {
            await reloadGate.WaitAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return ReloadError(503, "request cancelled");
        }
        try
        {
            ClientReloadResult result = await reload(ct).ConfigureAwait(false);
            return Json(200, ManagementJson.Reload(result));
        }
        catch (ManagementHookException ex)
        {
            return ReloadError(NormalizeStatus(ex.StatusCode), ex.Message);
        }
        catch (OperationCanceledException)
        {
            return ReloadError(503, "request cancelled");
        }
        catch (Exception)
        {
            return ReloadError(500, "reload failed");
        }
        finally
        {
            reloadGate.Release();
        }
    }

    private ManagementResponse ReloadError(int status, string message) =>
        Json(status, JsonOutput.Write(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("error", SanitizeMessage(message));
            writer.WriteEndObject();
        }, indented: false));

    private async Task<ManagementResponse> SwitchAsync(ManagementRequest request, CancellationToken ct)
    {
        if (!string.Equals((request.Method ?? "").ToUpperInvariant(), "POST", StringComparison.Ordinal))
            return MethodNotAllowed("POST");
        string name = request.QueryValue("exit");
        string lane = request.QueryValue("lane").Trim().ToLowerInvariant();
        string? laneValue = lane.Length == 0 ? null : lane;
        Func<string, string?, CancellationToken, Task<SwitchOutcome>>? switchHook = state.SwitchAsync;
        if (switchHook is null)
        {
            if (laneValue is not null) return Text(400, "this run has no lanes\n");
            YamabikoStatus? current = state.Status?.Invoke();
            bool known = current?.Exits is not null && current.Exits.Contains(name, StringComparer.Ordinal);
            return known
                ? Text(500, "exit switching is not available in this run\n")
                : Text(400, "unknown exit " + SanitizeMessage(name, 128) + "\n");
        }
        SwitchOutcome outcome = await switchHook(name, laneValue, ct).ConfigureAwait(false);
        switch (outcome.Kind)
        {
            case SwitchKind.Switched:
                YamabikoStatus? status = state.Status?.Invoke();
                string body = status is not null
                    ? ManagementJson.Status(status, hasMoved: true, moved: outcome.Moved)
                    : JsonOutput.Write(writer =>
                    {
                        writer.WriteStartObject();
                        writer.WritePropertyName("moved");
                        ManagementJson.WriteNode(writer, outcome.Moved);
                        writer.WriteEndObject();
                    }, indented: true);
                return Json(200, body, charset: true);
            case SwitchKind.Pending:
                return Text(202, SanitizeMessage(outcome.Message));
            case SwitchKind.UnknownExit:
                return Text(400, SanitizeMessage(outcome.Message.Length > 0 ? outcome.Message : "unknown exit " + name) + "\n");
            default:
                return Text(502, SanitizeMessage(outcome.Message.Length > 0 ? outcome.Message : "exit switch failed") + "\n");
        }
    }

    private ManagementResponse YamabikoFlows(ManagementRequest request)
    {
        if (!IsRead(request)) return MethodNotAllowed("GET");
        Func<JsonNode?>? flowsHook = state.YamabikoFlows;
        if (flowsHook is null) return Text(404, "this run keeps no book of its connections\n");
        JsonNode? flows = flowsHook();
        if (flows is null) return Text(404, "this run keeps no book of its connections\n");
        string body = JsonOutput.Write(writer =>
        {
            writer.WriteStartObject();
            writer.WritePropertyName("flows");
            ManagementJson.WriteNode(writer, flows);
            writer.WriteEndObject();
        }, indented: true);
        return Json(200, body, charset: true);
    }

    private async Task<ManagementResponse> CutFlowsAsync(ManagementRequest request, CancellationToken ct)
    {
        if (!string.Equals((request.Method ?? "").ToUpperInvariant(), "POST", StringComparison.Ordinal))
            return MethodNotAllowed("POST");
        string name = request.QueryValue("name");
        Func<string, CancellationToken, Task<int>>? cut = state.CutFlowsAsync;
        if (cut is null || name.Length == 0) return Text(400, "name= says whose connections to close\n");
        int closed = await cut(name, ct).ConfigureAwait(false);
        string body = JsonOutput.Write(writer =>
        {
            writer.WriteStartObject();
            writer.WriteNumber("closed", closed);
            writer.WriteEndObject();
        }, indented: true);
        return Json(200, body, charset: true);
    }

    private async Task<ManagementResponse> ConfigAsync(ManagementRequest request, CancellationToken ct)
    {
        if (state.ReadConfigAsync is null && state.WriteConfigAsync is null)
            return Text(404, NoConfigMessage + "\n");
        string method = (request.Method ?? "").ToUpperInvariant();
        if (method is "GET" or "HEAD")
        {
            if (state.ReadConfigAsync is null) return Text(404, NoConfigMessage + "\n");
            string? config = await state.ReadConfigAsync(ct).ConfigureAwait(false);
            if (config is null) return Text(404, NoConfigMessage + "\n");
            return Text(200, config, TextPlain);
        }
        if (method == "POST")
        {
            if (state.WriteConfigAsync is null) return Text(404, NoConfigMessage + "\n");
            string config;
            try
            {
                config = StrictUtf8.GetString(request.Body ?? []);
            }
            catch (DecoderFallbackException)
            {
                return Text(400, "invalid config: request body is not valid UTF-8\n");
            }
            ConfigSaveOutcome outcome = await state.WriteConfigAsync(config, ct).ConfigureAwait(false);
            return Text(200, SanitizeMessage(outcome.Message), TextPlain);
        }
        return MethodNotAllowed("GET", "POST");
    }

    private ManagementResponse Quit(ManagementRequest request)
    {
        if (!string.Equals((request.Method ?? "").ToUpperInvariant(), "POST", StringComparison.Ordinal))
            return MethodNotAllowed("POST");
        Func<Task>? quit = state.QuitAsync;
        if (quit is null) return Text(501, "this yamabiko cannot be stopped through the control plane\n");
        return new ManagementResponse
        {
            StatusCode = 200,
            ContentType = TextPlain,
            Body = Encoding.UTF8.GetBytes("stopping\n"),
            AfterSend = () =>
            {
                if (Interlocked.Exchange(ref quitRequested, 1) != 0) return;
                _ = Task.Run(async () =>
                {
                    try { await quit().ConfigureAwait(false); }
                    catch (Exception) { }
                });
            },
        };
    }

    private ManagementResponse MethodNotAllowed(params string[] allow) =>
        Text(405, "method not allowed\n").WithAllow(allow);

    private ManagementResponse WithGuardHeaders(ManagementResponse response)
    {
        ManagementResponse result = response;
        if (!response.Headers.ContainsKey("Cache-Control")) result = result.WithHeader("Cache-Control", "no-store");
        if (!response.Headers.ContainsKey("X-Content-Type-Options")) result = result.WithHeader("X-Content-Type-Options", "nosniff");
        return result;
    }

    private string SanitizeMessage(string? message) => SanitizeMessage(message, options.MaxErrorMessageLength);

    private static string SanitizeMessage(string? message, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(message)) return "";
        var characters = new char[Math.Min(message.Length, maxLength)];
        int length = 0;
        foreach (char c in message)
        {
            if (length == maxLength) break;
            char next = char.IsControl(c) ? ' ' : c;
            if (next == ' ' && length > 0 && characters[length - 1] == ' ') continue;
            characters[length++] = next;
        }
        return new string(characters, 0, length).Trim();
    }

    private static int NormalizeStatus(int status) => status is >= 400 and <= 599 ? status : 500;

    private static bool IsPort(string text)
    {
        foreach (char c in text)
        {
            if (c < '0' || c > '9') return false;
        }
        return text.Length <= 5;
    }

    private static ManagementResponse Text(int status, string body, string? contentType = null) =>
        contentType is null ? ManagementResponse.Text(status, body) : ManagementResponse.Text(status, body, contentType);

    private static ManagementResponse Json(int status, string body, bool charset = false) =>
        ManagementResponse.Json(status, body, charset);

    private sealed record Route(string Method, string Path, Func<ManagementRequest, CancellationToken, Task<ManagementResponse>> Handler);
}
