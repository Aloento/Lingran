using System.Buffers;
using System.Globalization;
using System.IO.Compression;
using System.Text;

namespace TsubasaSharp.V1.Cover;

/// <summary>
/// Serves public files from a configured directory. URL segments are strictly validated
/// (dotfiles, traversal, encoded separators, alternate data streams and unsafe names are
/// rejected), symlink components are resolved and must stay inside the configured root, and
/// only GET/HEAD are accepted. Directory listings, source/config/certificate file types and
/// dot-leading path segments are never exposed. Supports ETag/Last-Modified revalidation,
/// single-part byte ranges and Brotli/gzip compression.
/// </summary>
public sealed class StaticSiteHandler
{
    private static readonly Dictionary<string, string> ContentTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        [".html"] = "text/html; charset=utf-8",
        [".htm"] = "text/html; charset=utf-8",
        [".css"] = "text/css; charset=utf-8",
        [".js"] = "text/javascript; charset=utf-8",
        [".mjs"] = "text/javascript; charset=utf-8",
        [".json"] = "application/json; charset=utf-8",
        [".map"] = "application/json; charset=utf-8",
        [".svg"] = "image/svg+xml; charset=utf-8",
        [".png"] = "image/png",
        [".jpg"] = "image/jpeg",
        [".jpeg"] = "image/jpeg",
        [".gif"] = "image/gif",
        [".webp"] = "image/webp",
        [".avif"] = "image/avif",
        [".ico"] = "image/x-icon",
        [".woff2"] = "font/woff2",
        [".woff"] = "font/woff",
        [".ttf"] = "font/ttf",
        [".otf"] = "font/otf",
        [".txt"] = "text/plain; charset=utf-8",
        [".md"] = "text/markdown; charset=utf-8",
        [".xml"] = "application/xml; charset=utf-8",
        [".pdf"] = "application/pdf",
        [".mp4"] = "video/mp4",
        [".webm"] = "video/webm",
        [".mp3"] = "audio/mpeg",
        [".ogg"] = "audio/ogg",
        [".wasm"] = "application/wasm",
        [".csv"] = "text/csv; charset=utf-8",
        [".zip"] = "application/zip",
    };

    private static readonly HashSet<string> BlockedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".config", ".ini", ".conf", ".toml", ".yaml", ".yml", ".env",
        ".pem", ".key", ".pfx", ".p12", ".crt", ".cer", ".der", ".csr", ".p8", ".jks", ".keystore", ".kdbx",
        ".sqlite", ".db", ".csproj", ".props", ".targets", ".sln", ".slnx", ".sh", ".ps1", ".bat", ".cmd", ".cs", ".vb", ".fs",
    };

    private static readonly HashSet<string> CompressibleExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".html", ".htm", ".css", ".js", ".mjs", ".json", ".map", ".svg", ".txt", ".md", ".xml", ".csv", ".wasm",
    };

    private readonly StaticSiteOptions _options;
    private readonly string _root;
    private readonly string _rootPrefix;
    private readonly StringComparison _pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    public StaticSiteHandler(StaticSiteOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        ValidatePathPrefix(options.PathPrefix);
        ValidateCacheControl(options.CacheControl);
        if (options.MaxCompressionBytes is < 1024 or > 64L * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(options), "MaxCompressionBytes must be between 1 KiB and 64 MiB.");
        if (string.IsNullOrWhiteSpace(options.RootDirectory)) throw new ArgumentException("StaticSiteOptions.RootDirectory must be configured.", nameof(options));
        var full = Path.GetFullPath(options.RootDirectory);
        if (!Directory.Exists(full)) throw new ArgumentException("StaticSiteOptions.RootDirectory does not exist or is not a directory.", nameof(options));
        var info = new DirectoryInfo(full);
        FileSystemInfo? target = null;
        if ((info.Attributes & FileAttributes.ReparsePoint) != 0) target = info.ResolveLinkTarget(returnFinalTarget: true);
        var real = target?.FullName is not null ? Path.GetFullPath(target.FullName) : full;
        _root = Path.TrimEndingDirectorySeparator(real);
        _rootPrefix = Path.EndsInDirectorySeparator(_root) ? _root : _root + Path.DirectorySeparatorChar;
    }

    public async Task HandleAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var cancellationToken = context.RequestAborted;
        if (!HttpMethods.IsGet(context.Request.Method) && !HttpMethods.IsHead(context.Request.Method))
        {
            await WritePlainAsync(context, StatusCodes.Status405MethodNotAllowed, "Method not allowed. This site serves GET and HEAD only.", "GET, HEAD").ConfigureAwait(false);
            return;
        }

        var relativePath = ExtractRelativePath(context.Request.Path.Value ?? "/");
        if (relativePath is null)
        {
            await WritePlainAsync(context, StatusCodes.Status404NotFound, "Not found.").ConfigureAwait(false);
            return;
        }
        var (segments, requireDirectory) = relativePath.Value;
        var resolved = ResolveFile(segments, requireDirectory);
        if (resolved is null)
        {
            await WritePlainAsync(context, StatusCodes.Status404NotFound, "Not found.").ConfigureAwait(false);
            return;
        }
        try
        {
            await ServeAsync(context, resolved, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            if (!context.Response.HasStarted) await WritePlainAsync(context, StatusCodes.Status404NotFound, "Not found.").ConfigureAwait(false);
            else context.Abort();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            if (!context.Response.HasStarted) await WritePlainAsync(context, StatusCodes.Status500InternalServerError, "The file could not be served.").ConfigureAwait(false);
            else context.Abort();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
    }

    private (List<string> Segments, bool RequireDirectory)? ExtractRelativePath(string requestPath)
    {
        var prefix = _options.PathPrefix;
        string remainder;
        if (prefix == "/")
        {
            remainder = requestPath;
        }
        else if (string.Equals(requestPath, prefix, StringComparison.Ordinal))
        {
            remainder = "/";
        }
        else if (requestPath.StartsWith(prefix + "/", StringComparison.Ordinal))
        {
            remainder = requestPath[prefix.Length..];
        }
        else
        {
            return null;
        }
        if (remainder.Length == 0 || remainder[0] != '/') return null;
        if (remainder.Contains('\0', StringComparison.Ordinal) || remainder.Contains('\\', StringComparison.Ordinal)) return null;
        foreach (var character in remainder)
        {
            if (char.IsControl(character)) return null;
        }

        var requireDirectory = remainder.EndsWith('/', StringComparison.Ordinal);
        var rawSegments = remainder.Split('/');
        var segments = new List<string>();
        for (var index = 1; index < rawSegments.Length; index++)
        {
            var segment = rawSegments[index];
            if (segment.Length == 0)
            {
                if (index == rawSegments.Length - 1) continue;
                return null;
            }
            if (!IsSafeSegment(segment)) return null;
            segments.Add(segment);
        }
        return (segments, requireDirectory);
    }

    private static bool IsSafeSegment(string segment)
    {
        if (segment.Length is 0 or > 255) return false;
        if (segment is "." or "..") return false;
        if (segment[0] == '.') return false;
        if (segment[^1] is '.' or ' ') return false;
        if (segment.Contains('\0', StringComparison.Ordinal)) return false;
        foreach (var character in segment)
        {
            if (char.IsControl(character)) return false;
            if (character is ':' or '*' or '?' or '"' or '<' or '>' or '|' or '/' or '\\') return false;
        }
        return true;
    }

    private string? ResolveFile(List<string> segments, bool requireDirectory)
    {
        var current = _root;
        var currentIsDirectory = true;
        foreach (var segment in segments)
        {
            if (!currentIsDirectory) return null;
            var candidate = Path.Combine(current, segment);
            var resolved = ResolveEntry(candidate, out var attributes);
            if (resolved is null) return null;
            if ((attributes & FileAttributes.Hidden) != 0) return null;
            current = resolved;
            currentIsDirectory = (attributes & FileAttributes.Directory) != 0;
        }
        if (requireDirectory && !currentIsDirectory) return null;
        if (currentIsDirectory)
        {
            if (!_options.EnableDirectoryIndex) return null;
            var indexCandidate = Path.Combine(current, "index.html");
            var index = ResolveEntry(indexCandidate, out var indexAttributes);
            if (index is null) return null;
            if ((indexAttributes & (FileAttributes.Directory | FileAttributes.Hidden | FileAttributes.ReparsePoint)) != 0) return null;
            current = index;
        }
        if (!IsWithinRoot(current)) return null;
        return IsBlockedFileName(Path.GetFileName(current)) ? null : current;
    }

    private string? ResolveEntry(string candidate, out FileAttributes attributes)
    {
        attributes = default;
        if (!TryGetAttributes(candidate, out attributes)) return null;
        if ((attributes & FileAttributes.ReparsePoint) != 0)
        {
            FileSystemInfo? target;
            try
            {
                target = File.ResolveLinkTarget(candidate, returnFinalTarget: true);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
            {
                return null;
            }
            if (target is null) return null;
            candidate = Path.TrimEndingDirectorySeparator(Path.GetFullPath(target.FullName));
            if (!TryGetAttributes(candidate, out attributes)) return null;
            if ((attributes & FileAttributes.ReparsePoint) != 0) return null;
        }
        return IsWithinRoot(candidate) ? candidate : null;
    }

    private static bool TryGetAttributes(string path, out FileAttributes attributes)
    {
        try
        {
            attributes = File.GetAttributes(path);
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            attributes = default;
            return false;
        }
    }

    private bool IsWithinRoot(string path)
        => path.StartsWith(_rootPrefix, _pathComparison) && path.Length > _rootPrefix.Length;

    private static bool IsBlockedFileName(string fileName)
    {
        if (fileName.Length == 0 || fileName[0] == '.') return true;
        if (fileName.EndsWith('~', StringComparison.Ordinal)) return true;
        var extension = Path.GetExtension(fileName);
        return extension.Length > 0 && BlockedExtensions.Contains(extension);
    }

    private async Task ServeAsync(HttpContext context, string path, CancellationToken cancellationToken)
    {
        var request = context.Request;
        var isHead = HttpMethods.IsHead(request.Method);
        await using var stream = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.Read,
            BufferSize = 0,
            Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
        });

        var length = stream.Length;
        var lastWrite = File.GetLastWriteTimeUtc(path);
        var lastModifiedSeconds = lastWrite.AddTicks(-(lastWrite.Ticks % TimeSpan.TicksPerSecond));
        var contentType = GetContentType(path);
        var baseEtag = "\"" + length.ToString("x", CultureInfo.InvariantCulture) + "-" + lastWrite.Ticks.ToString("x", CultureInfo.InvariantCulture) + "\"";

        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        context.Response.Headers.CacheControl = _options.CacheControl;
        context.Response.Headers.LastModified = lastModifiedSeconds.ToString("R", CultureInfo.InvariantCulture);
        context.Response.ContentType = contentType;
        if (CompressibleExtensions.Contains(Path.GetExtension(path))) context.Response.Headers.Vary = "Accept-Encoding";

        var rangeState = RangeState.Ignore;
        long rangeStart = 0;
        long rangeEnd = 0;
        if (_options.EnableRangeRequests && TryGetRange(request.Headers.Range.ToString(), length, out rangeState, out rangeStart, out rangeEnd))
        {
            if (rangeState == RangeState.Valid && request.Headers.IfRange.Count > 0 && !IfRangeMatches(request.Headers.IfRange.ToString(), baseEtag, lastModifiedSeconds))
            {
                rangeState = RangeState.Ignore;
            }
        }
        else
        {
            rangeState = RangeState.Ignore;
        }

        if (rangeState == RangeState.Unsatisfiable)
        {
            context.Response.StatusCode = StatusCodes.Status416RangeNotSatisfiable;
            context.Response.Headers.AcceptRanges = "bytes";
            context.Response.Headers.ContentRange = "bytes */" + length.ToString(CultureInfo.InvariantCulture);
            context.Response.Headers.ETag = baseEtag;
            context.Response.ContentLength = 0;
            return;
        }

        if (rangeState == RangeState.Valid)
        {
            context.Response.StatusCode = StatusCodes.Status206PartialContent;
            context.Response.Headers.AcceptRanges = "bytes";
            context.Response.Headers.ContentRange = "bytes " + rangeStart.ToString(CultureInfo.InvariantCulture) + "-" + rangeEnd.ToString(CultureInfo.InvariantCulture) + "/" + length.ToString(CultureInfo.InvariantCulture);
            context.Response.Headers.ETag = baseEtag;
            context.Response.ContentLength = rangeEnd - rangeStart + 1;
            if (!isHead) await CopyBytesAsync(stream, context.Response.Body, rangeStart, rangeEnd - rangeStart + 1, cancellationToken).ConfigureAwait(false);
            return;
        }

        string? encoding = null;
        if (!isHead && _options.EnableCompression && length > 0 && length <= _options.MaxCompressionBytes && CompressibleExtensions.Contains(Path.GetExtension(path)))
        {
            encoding = NegotiateEncoding(request.Headers.AcceptEncoding.ToString());
        }
        var etag = encoding is null ? baseEtag : baseEtag[..^1] + "-" + encoding + "\"";
        context.Response.Headers.ETag = etag;
        if (encoding is null && _options.EnableRangeRequests) context.Response.Headers.AcceptRanges = "bytes";

        var ifNoneMatch = request.Headers.IfNoneMatch.ToString();
        if (ifNoneMatch.Length > 0)
        {
            if (IfNoneMatchMatches(ifNoneMatch, etag))
            {
                context.Response.StatusCode = StatusCodes.Status304NotModified;
                return;
            }
        }
        else if (request.Headers.IfModifiedSince.Count > 0
            && DateTimeOffset.TryParse(request.Headers.IfModifiedSince.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var since)
            && lastModifiedSeconds <= since.UtcDateTime)
        {
            context.Response.StatusCode = StatusCodes.Status304NotModified;
            return;
        }

        if (encoding is not null)
        {
            var compressed = await CompressAsync(stream, length, encoding, cancellationToken).ConfigureAwait(false);
            context.Response.Headers.ContentEncoding = encoding;
            context.Response.ContentLength = compressed.Length;
            await context.Response.Body.WriteAsync(compressed, cancellationToken).ConfigureAwait(false);
            return;
        }

        context.Response.ContentLength = length;
        if (!isHead) await CopyBytesAsync(stream, context.Response.Body, 0, length, cancellationToken).ConfigureAwait(false);
    }

    private static string GetContentType(string path)
        => ContentTypes.TryGetValue(Path.GetExtension(path), out var contentType) ? contentType : "application/octet-stream";

    private static bool TryGetRange(string header, long length, out RangeState state, out long start, out long end)
    {
        state = RangeState.Ignore;
        start = 0;
        end = 0;
        if (string.IsNullOrWhiteSpace(header)) return false;
        var value = header.Trim();
        if (!value.StartsWith("bytes=", StringComparison.OrdinalIgnoreCase)) return false;
        var spec = value[6..].Trim();
        if (spec.Length == 0 || spec.Contains(',', StringComparison.Ordinal)) return false;
        var dash = spec.IndexOf('-', StringComparison.Ordinal);
        if (dash < 0 || spec.IndexOf('-', dash + 1) >= 0) return false;
        var first = spec[..dash].Trim();
        var second = spec[(dash + 1)..].Trim();
        if (first.Length == 0 && second.Length == 0) return false;
        if (first.Length == 0)
        {
            if (!TryParseNonNegative(second, out var suffix)) return false;
            if (suffix == 0 || length == 0)
            {
                state = RangeState.Unsatisfiable;
                return true;
            }
            start = suffix >= length ? 0 : length - suffix;
            end = length - 1;
            state = RangeState.Valid;
            return true;
        }
        if (!TryParseNonNegative(first, out var rangeStart)) return false;
        long rangeEnd;
        if (second.Length == 0) rangeEnd = long.MaxValue;
        else if (!TryParseNonNegative(second, out rangeEnd)) return false;
        if (rangeEnd < rangeStart) return false;
        if (length == 0 || rangeStart >= length)
        {
            state = RangeState.Unsatisfiable;
            return true;
        }
        start = rangeStart;
        end = Math.Min(rangeEnd, length - 1);
        state = RangeState.Valid;
        return true;
    }

    private static bool TryParseNonNegative(string value, out long result)
    {
        result = 0;
        if (value.Length == 0) return false;
        foreach (var character in value)
        {
            if (character is < '0' or > '9') return false;
        }
        return long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out result);
    }

    private static bool IfRangeMatches(string ifRange, string etag, DateTime lastModifiedSeconds)
    {
        var value = ifRange.Trim();
        if (value.Length == 0) return false;
        if (value.StartsWith('"', StringComparison.Ordinal)) return string.Equals(value, etag, StringComparison.Ordinal);
        if (value.StartsWith("W/", StringComparison.Ordinal)) return false;
        return DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date)
            && lastModifiedSeconds <= date.UtcDateTime;
    }

    private static bool IfNoneMatchMatches(string header, string etag)
    {
        if (header.Trim() == "*") return true;
        foreach (var raw in header.Split(','))
        {
            var candidate = raw.Trim();
            if (candidate.StartsWith("W/", StringComparison.Ordinal)) candidate = candidate[2..];
            if (string.Equals(candidate, etag, StringComparison.Ordinal)) return true;
        }
        return false;
    }

    private static string? NegotiateEncoding(string header)
    {
        if (string.IsNullOrWhiteSpace(header)) return null;
        double? brotliQuality = null;
        double? gzipQuality = null;
        double? wildcardQuality = null;
        foreach (var rawPart in header.Split(','))
        {
            var tokens = rawPart.Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length == 0) continue;
            var name = tokens[0].ToLowerInvariant();
            var quality = 1.0;
            foreach (var parameter in tokens.Skip(1))
            {
                if (!parameter.StartsWith("q=", StringComparison.OrdinalIgnoreCase)) continue;
                if (!double.TryParse(parameter[2..], NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out quality)) quality = 0;
            }
            if (quality is < 0 or > 1) quality = 0;
            switch (name)
            {
                case "br": brotliQuality = quality; break;
                case "gzip": gzipQuality = quality; break;
                case "*": wildcardQuality = quality; break;
            }
        }
        var br = brotliQuality ?? wildcardQuality ?? 0;
        var gz = gzipQuality ?? wildcardQuality ?? 0;
        if (br <= 0 && gz <= 0) return null;
        return br >= gz ? "br" : "gzip";
    }

    private static async Task<byte[]> CompressAsync(Stream source, long length, string encoding, CancellationToken cancellationToken)
    {
        var data = new byte[(int)length];
        await source.ReadExactlyAsync(data.AsMemory(), cancellationToken).ConfigureAwait(false);
        await using var output = new MemoryStream();
        if (encoding == "br")
        {
            await using var brotli = new BrotliStream(output, CompressionLevel.Optimal, leaveOpen: true);
            await brotli.WriteAsync(data, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await using var gzip = new GZipStream(output, CompressionLevel.Optimal, leaveOpen: true);
            await gzip.WriteAsync(data, cancellationToken).ConfigureAwait(false);
        }
        return output.ToArray();
    }

    private static async Task CopyBytesAsync(Stream source, Stream destination, long offset, long count, CancellationToken cancellationToken)
    {
        source.Seek(offset, SeekOrigin.Begin);
        var buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
        try
        {
            var remaining = count;
            while (remaining > 0)
            {
                var toRead = (int)Math.Min(buffer.Length, remaining);
                var read = await source.ReadAsync(buffer.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
                if (read == 0) break;
                await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                remaining -= read;
            }
            await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static void ValidatePathPrefix(string prefix)
    {
        if (string.IsNullOrEmpty(prefix) || prefix[0] != '/' || prefix.Contains("//", StringComparison.Ordinal) || prefix.Contains('\\', StringComparison.Ordinal) || prefix.Contains('?', StringComparison.Ordinal) || prefix.Contains('#', StringComparison.Ordinal) || prefix.Any(char.IsWhiteSpace) || prefix.Any(char.IsControl) || prefix.Split('/').Any(segment => segment is "." or ".."))
            throw new ArgumentException("PathPrefix must be an absolute URL path beginning with / without empty, dot, query or fragment segments.", nameof(prefix));
        if (prefix.Length > 1 && prefix.EndsWith('/', StringComparison.Ordinal))
            throw new ArgumentException("PathPrefix must not end with / unless it is the root prefix.", nameof(prefix));
    }

    private static void ValidateCacheControl(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 200 || value.Contains('\r', StringComparison.Ordinal) || value.Contains('\n', StringComparison.Ordinal))
            throw new ArgumentException("CacheControl must be a single non-empty header value of at most 200 characters.", nameof(value));
    }

    private static async Task WritePlainAsync(HttpContext context, int statusCode, string message, string? allow = null)
    {
        if (context.Response.HasStarted)
        {
            context.Abort();
            return;
        }
        context.Response.Clear();
        context.Response.StatusCode = statusCode;
        context.Response.ContentType = "text/plain; charset=utf-8";
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.Headers.CacheControl = "no-store";
        if (allow is not null) context.Response.Headers.Allow = allow;
        var bytes = Encoding.UTF8.GetBytes(message);
        context.Response.ContentLength = bytes.Length;
        if (HttpMethods.IsHead(context.Request.Method)) return;
        try
        {
            await context.Response.Body.WriteAsync(bytes, context.RequestAborted).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            context.Abort();
        }
        catch (IOException)
        {
            context.Abort();
        }
    }

    private enum RangeState
    {
        Ignore,
        Valid,
        Unsatisfiable,
    }
}
