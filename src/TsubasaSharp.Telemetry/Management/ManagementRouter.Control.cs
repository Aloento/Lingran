using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace TsubasaSharp.Telemetry.Management;

/// <summary>Product identity, sequenced logs and metadata-driven settings for the additive v1 control surface.</summary>
public sealed partial class ManagementRouter
{
    private static readonly TimeSpan DefaultLogWait = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan MaxLogWait = TimeSpan.FromSeconds(30);

    private ManagementResponse About(ManagementRequest request)
    {
        if (!IsRead(request)) return MethodNotAllowed("GET");
        AboutInfo? about = state.About?.Invoke();
        if (about is null) return Text(404, "about is not available\n");
        return Json(200, ManagementJson.About(about));
    }

    private async Task<ManagementResponse> LogsAsync(ManagementRequest request, CancellationToken ct)
    {
        if (!IsRead(request)) return MethodNotAllowed("GET");
        ManagementLogRing? logs = state.Logs;
        if (logs is null) return Text(404, "no log ring is available\n");
        string afterText = request.QueryValue("after");
        if (!TryParseLogCursor(afterText, out ulong after)) return Text(400, "after must be a non-negative integer\n");
        ManagementLogSnapshot snapshot;
        if (request.Query.TryGetValue("wait", out string? waitText))
        {
            if (!TryParseLogWait(waitText, out TimeSpan wait))
                return Text(400, "wait must be a non-negative number of milliseconds or seconds, at most 30s\n");
            snapshot = await logs.WaitAsync(after, wait, ct).ConfigureAwait(false);
        }
        else
        {
            snapshot = logs.Read(after);
        }
        return Json(200, ManagementJson.Logs(snapshot));
    }

    private async Task<ManagementResponse> SettingsAsync(ManagementRequest request, CancellationToken ct)
    {
        string method = (request.Method ?? "").ToUpperInvariant();
        if (method is "GET" or "HEAD")
        {
            IReadOnlyList<SettingInfo>? settings = state.Settings?.Invoke();
            if (settings is null) return Text(404, "settings are not available\n");
            return Json(200, ManagementJson.Settings(settings));
        }
        if (method != "POST") return MethodNotAllowed("GET", "POST");
        Func<IReadOnlyDictionary<string, JsonNode?>, CancellationToken, Task<SettingsUpdateOutcome>>? apply = state.ApplySettingsAsync;
        if (apply is null) return Text(404, "settings are not available\n");
        if (!TryParseSettingsBody(request.Body ?? [], out Dictionary<string, JsonNode?> values))
            return SettingsError(new SettingsFailure
            {
                StatusCode = 400,
                Code = "invalid_json",
                Message = "request body must be a valid JSON object mapping setting names to values without duplicate names",
            });
        try
        {
            await reloadGate.WaitAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return SettingsError(new SettingsFailure { StatusCode = 503, Code = "cancelled", Message = "request cancelled" });
        }
        try
        {
            SettingsUpdateOutcome outcome = await apply(values, ct).ConfigureAwait(false);
            if (outcome.Failure is not null) return SettingsError(outcome.Failure);
            IReadOnlyList<SettingInfo> settings = outcome.Settings ?? state.Settings?.Invoke() ?? [];
            return Json(200, ManagementJson.SettingsUpdated(outcome with { Settings = settings }));
        }
        catch (ManagementHookException ex)
        {
            int status = NormalizeStatus(ex.StatusCode);
            return SettingsError(new SettingsFailure
            {
                StatusCode = status,
                Code = status == 503 ? "unavailable" : "settings_failed",
                Message = ex.Message,
            });
        }
        catch (OperationCanceledException)
        {
            return SettingsError(new SettingsFailure { StatusCode = 503, Code = "cancelled", Message = "request cancelled" });
        }
        catch (Exception)
        {
            return SettingsError(new SettingsFailure { StatusCode = 500, Code = "internal_error", Message = "settings update failed" });
        }
        finally
        {
            reloadGate.Release();
        }
    }

    private ManagementResponse SettingsError(SettingsFailure failure)
    {
        int status = NormalizeStatus(failure.StatusCode);
        string? field = failure.Field is null ? null : SanitizeMessage(failure.Field, 128);
        var fields = new List<string>();
        if (failure.Fields is not null)
        {
            foreach (string name in failure.Fields)
            {
                string safe = SanitizeMessage(name, 128);
                if (safe.Length > 0) fields.Add(safe);
            }
        }
        SettingsFailure safeFailure = failure with
        {
            StatusCode = status,
            Message = SanitizeMessage(failure.Message),
            Field = string.IsNullOrEmpty(field) ? null : field,
            Fields = fields,
        };
        return Json(status, ManagementJson.SettingsFailure(safeFailure));
    }

    private bool TryParseSettingsBody(byte[] body, out Dictionary<string, JsonNode?> values)
    {
        values = new Dictionary<string, JsonNode?>(StringComparer.Ordinal);
        string text;
        try
        {
            text = StrictUtf8.GetString(body);
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
        try
        {
            using JsonDocument document = JsonDocument.Parse(text, new JsonDocumentOptions
            {
                MaxDepth = 16,
                CommentHandling = JsonCommentHandling.Disallow,
                AllowTrailingCommas = false,
            });
            if (document.RootElement.ValueKind != JsonValueKind.Object) return false;
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonProperty property in document.RootElement.EnumerateObject())
            {
                if (!names.Add(property.Name)) return false;
                values[property.Name] = JsonNode.Parse(property.Value.GetRawText());
            }
            return true;
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException)
        {
            return false;
        }
    }

    private static bool TryParseLogCursor(string text, out ulong after)
    {
        after = 0;
        if (text.Length == 0) return true;
        foreach (char c in text)
        {
            if (c < '0' || c > '9') return false;
        }
        return ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out after);
    }

    private static bool TryParseLogWait(string? text, out TimeSpan wait)
    {
        wait = DefaultLogWait;
        if (string.IsNullOrWhiteSpace(text)) return true;
        string value = text.Trim();
        if (string.Equals(value, "true", StringComparison.OrdinalIgnoreCase)) return true;
        ulong factor = 1;
        if (value.EndsWith("ms", StringComparison.OrdinalIgnoreCase))
        {
            value = value[..^2];
        }
        else if (value.EndsWith("s", StringComparison.OrdinalIgnoreCase))
        {
            value = value[..^1];
            factor = 1000;
        }
        if (value.Length == 0) return false;
        foreach (char c in value)
        {
            if (c < '0' || c > '9') return false;
        }
        value = value.TrimStart('0');
        if (value.Length == 0)
        {
            wait = TimeSpan.Zero;
            return true;
        }
        if (value.Length > 9)
        {
            wait = MaxLogWait;
            return true;
        }
        ulong amount = ulong.Parse(value, NumberStyles.None, CultureInfo.InvariantCulture);
        ulong milliseconds = factor == 1 ? amount : amount * factor;
        wait = milliseconds >= (ulong)MaxLogWait.TotalMilliseconds ? MaxLogWait : TimeSpan.FromMilliseconds(milliseconds);
        return true;
    }
}
