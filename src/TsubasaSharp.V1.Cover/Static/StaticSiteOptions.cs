namespace TsubasaSharp.V1.Cover;

/// <summary>Settings for serving a fixed directory of public static files.</summary>
public sealed class StaticSiteOptions
{
    /// <summary>Directory containing only public website assets. It must already exist when the handler is created.</summary>
    public string? RootDirectory { get; init; }

    /// <summary>Local URL path prefix. Defaults to "/".</summary>
    public string PathPrefix { get; init; } = "/";

    /// <summary>Serve index.html for directory requests. Directory listings are never generated.</summary>
    public bool EnableDirectoryIndex { get; init; } = true;

    /// <summary>Enable single-part HTTP byte ranges (206 / 416) and Accept-Ranges on identity responses.</summary>
    public bool EnableRangeRequests { get; init; } = true;

    /// <summary>Enable Brotli or gzip compression for compressible text assets within <see cref="MaxCompressionBytes"/>.</summary>
    public bool EnableCompression { get; init; } = true;

    /// <summary>Largest file that may be buffered for on-the-fly compression. Larger files are streamed identity.</summary>
    public long MaxCompressionBytes { get; init; } = 4L * 1024 * 1024;

    /// <summary>Cache-Control value sent for static responses.</summary>
    public string CacheControl { get; init; } = "public, max-age=300";
}
