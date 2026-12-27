using System.Diagnostics;
using System.Text;
using Microsoft.AspNetCore.Http;

namespace TsubasaSharp.V1.HttpLane.Tests;

internal static class LaneTestSupport
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    public static byte[] Payload(string value) => Encoding.ASCII.GetBytes(value);

    /// <summary>A real lane server whose path does not match the synthetic fallback endpoint used by client tests.</summary>
    public static HttpLaneServer CreateSyntheticFallbackServer() => new(new HttpLaneServerOptions
    {
        Path = "/__synthetic_fallback_not_a_lane",
        RequireHttps = false,
    });

    public static async Task WriteBinaryResponseAsync(HttpContext context, ReadOnlyMemory<byte> body)
    {
        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Response.ContentType = "application/octet-stream";
        context.Response.Headers.CacheControl = "no-store";
        context.Response.ContentLength = body.Length;
        await context.Response.Body.WriteAsync(body, context.RequestAborted);
    }

    public static async Task WaitUntilAsync(Func<bool> condition, string message)
    {
        var elapsed = Stopwatch.StartNew();
        while (!condition())
        {
            if (elapsed.Elapsed > Timeout)
            {
                Assert.True(condition(), message);
                return;
            }

            await Task.Delay(10);
        }
    }
}
