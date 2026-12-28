using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace TsubasaSharp.Acme.Tests;

/// <summary>
/// In-process stand-in for the Cloudflare v4 DNS-records API, used only to exercise
/// <see cref="CloudflareDns01Provider"/> against the real local Pebble validation path. It
/// mirrors TXT create/delete operations to pebble-challtestsrv's management interface. No real
/// Cloudflare endpoint is contacted, the token is a constant synthetic placeholder, and only
/// example.com records are accepted.
/// </summary>
internal sealed class FakeCloudflareDnsApi : HttpMessageHandler
{
    public const string ApiToken = "synthetic-local-pebble-token-not-a-secret";
    public const string ApiBaseUrl = "http://cloudflare.invalid/client/v4/";
    public const string ZoneId = "zone-example";
    public const string ZoneName = "example.com";

    private readonly Func<string, string, CancellationToken, Task> _setTxt;
    private readonly Func<string, CancellationToken, Task> _clearTxt;
    private readonly object _gate = new();
    private readonly List<TxtRecord> _records = [];
    private int _nextId;
    private int _createRequests;
    private int _deleteRequests;
    private int _listRequests;
    private int _zoneRequests;
    private int _unauthorizedRequests;

    public FakeCloudflareDnsApi(
        Func<string, string, CancellationToken, Task> setTxt,
        Func<string, CancellationToken, Task> clearTxt)
    {
        _setTxt = setTxt;
        _clearTxt = clearTxt;
    }

    public int RecordCount
    {
        get
        {
            lock (_gate)
            {
                return _records.Count;
            }
        }
    }

    public int CreateRequests => Volatile.Read(ref _createRequests);

    public int DeleteRequests => Volatile.Read(ref _deleteRequests);

    public int ListRequests => Volatile.Read(ref _listRequests);

    public int ZoneRequests => Volatile.Read(ref _zoneRequests);

    public int UnauthorizedRequests => Volatile.Read(ref _unauthorizedRequests);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.RequestUri is null || request.Method is null)
        {
            return CreateError(400, 7000, "Malformed request.");
        }

        if (request.Headers.Authorization is not { Scheme: "Bearer" } authorization ||
            !string.Equals(authorization.Parameter, ApiToken, StringComparison.Ordinal))
        {
            Interlocked.Increment(ref _unauthorizedRequests);
            return CreateError(401, 10000, "Authentication error.");
        }

        if (!string.Equals(request.RequestUri.Host, "cloudflare.invalid", StringComparison.OrdinalIgnoreCase) ||
            !request.RequestUri.AbsolutePath.StartsWith("/client/v4/", StringComparison.Ordinal))
        {
            return CreateError(404, 7003, "Unexpected synthetic API target.");
        }

        string relative = request.RequestUri.AbsolutePath["/client/v4/".Length..].TrimEnd('/');
        string method = request.Method.Method;
        if (relative == "zones" && method == "GET")
        {
            Interlocked.Increment(ref _zoneRequests);
            return CreateJson(200, new
            {
                success = true,
                result = new[] { new { id = ZoneId, name = ZoneName, status = "active" } },
                errors = Array.Empty<object>(),
                result_info = new { page = 1, per_page = 100, total_pages = 1, count = 1, total_count = 1 },
            });
        }

        string recordsPath = "zones/" + ZoneId + "/dns_records";
        if (relative == recordsPath && method == "GET")
        {
            Interlocked.Increment(ref _listRequests);
            string? requestedName = QueryParameter(request.RequestUri, "name");
            List<TxtRecord> snapshot;
            lock (_gate)
            {
                snapshot = _records
                    .Where(record => requestedName is null || string.Equals(record.Name, requestedName, StringComparison.OrdinalIgnoreCase))
                    .ToList();
            }

            return CreateJson(200, new
            {
                success = true,
                result = snapshot.Select(record => new
                {
                    id = record.Id,
                    type = "TXT",
                    name = record.Name,
                    content = record.Content,
                    ttl = record.Ttl,
                }).ToArray(),
                errors = Array.Empty<object>(),
                result_info = new { page = 1, per_page = 100, total_pages = 1, count = snapshot.Count, total_count = snapshot.Count },
            });
        }

        if (relative == recordsPath && method == "POST")
        {
            if (request.Content is null)
            {
                return CreateError(400, 6003, "Malformed request body.");
            }

            string body = await request.Content.ReadAsStringAsync(cancellationToken);
            string? type;
            string? name;
            string? content;
            int ttl;
            try
            {
                using JsonDocument document = JsonDocument.Parse(body);
                JsonElement root = document.RootElement;
                type = root.GetProperty("type").GetString();
                name = root.GetProperty("name").GetString();
                content = root.GetProperty("content").GetString();
                ttl = root.GetProperty("ttl").GetInt32();
            }
            catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
            {
                return CreateError(400, 6003, "Malformed request body.");
            }

            if (type != "TXT" || string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(content) || ttl <= 0)
            {
                return CreateError(400, 6003, "Only positive-TTL TXT records are accepted by this synthetic API.");
            }

            if (!string.Equals(name, ZoneName, StringComparison.OrdinalIgnoreCase) &&
                !name.EndsWith("." + ZoneName, StringComparison.OrdinalIgnoreCase))
            {
                return CreateError(403, 9109, "Record is outside the synthetic example.com zone.");
            }

            TxtRecord created;
            lock (_gate)
            {
                created = new TxtRecord("rec-" + (++_nextId).ToString(System.Globalization.CultureInfo.InvariantCulture), name, content, ttl);
                _records.Add(created);
            }

            Interlocked.Increment(ref _createRequests);
            await ReconcileHostAsync(created.Name, cancellationToken);
            return CreateJson(200, new
            {
                success = true,
                result = new { id = created.Id, type = "TXT", name = created.Name, content = created.Content, ttl = created.Ttl },
                errors = Array.Empty<object>(),
            });
        }

        string deletePrefix = recordsPath + "/";
        if (relative.StartsWith(deletePrefix, StringComparison.Ordinal) && method == "DELETE")
        {
            string id = Uri.UnescapeDataString(relative[deletePrefix.Length..]);
            TxtRecord? removed = null;
            lock (_gate)
            {
                int index = _records.FindIndex(record => string.Equals(record.Id, id, StringComparison.Ordinal));
                if (index >= 0)
                {
                    removed = _records[index];
                    _records.RemoveAt(index);
                }
            }

            if (removed is null)
            {
                return CreateError(404, 81044, "Record not found.");
            }

            Interlocked.Increment(ref _deleteRequests);
            await ReconcileHostAsync(removed.Name, cancellationToken);
            return CreateJson(200, new { success = true, result = new { id }, errors = Array.Empty<object>() });
        }

        return CreateError(404, 7003, "Synthetic API route not found.");
    }

    private async Task ReconcileHostAsync(string host, CancellationToken cancellationToken)
    {
        TxtRecord? latest;
        lock (_gate)
        {
            latest = null;
            for (int index = _records.Count - 1; index >= 0; index--)
            {
                if (string.Equals(_records[index].Name, host, StringComparison.OrdinalIgnoreCase))
                {
                    latest = _records[index];
                    break;
                }
            }
        }

        if (latest is null)
        {
            await _clearTxt(host, cancellationToken);
        }
        else
        {
            await _setTxt(host, latest.Content, cancellationToken);
        }
    }

    private static string? QueryParameter(Uri uri, string key)
    {
        string query = uri.Query.TrimStart('?');
        foreach (string part in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int separator = part.IndexOf('=');
            string name = separator < 0 ? part : part[..separator];
            if (!string.Equals(Uri.UnescapeDataString(name), key, StringComparison.Ordinal))
            {
                continue;
            }

            string value = separator < 0 ? string.Empty : part[(separator + 1)..];
            return Uri.UnescapeDataString(value.Replace('+', ' '));
        }

        return null;
    }

    private static HttpResponseMessage CreateError(int status, int code, string message)
    {
        return CreateJson(status, new
        {
            success = false,
            result = (object?)null,
            errors = new[] { new { code, message } },
        });
    }

    private static HttpResponseMessage CreateJson(int status, object payload)
    {
        ByteArrayContent content = new(JsonSerializer.SerializeToUtf8Bytes(payload));
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        return new HttpResponseMessage((HttpStatusCode)status) { Content = content };
    }

    private sealed record TxtRecord(string Id, string Name, string Content, int Ttl);
}
