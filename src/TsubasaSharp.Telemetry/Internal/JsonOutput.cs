using System.Buffers;
using System.Text;
using System.Text.Json;

namespace TsubasaSharp.Telemetry.Internal;

/// <summary>Shared JSON text encoders for the management responses.</summary>
internal static class JsonOutput
{
    /// <summary>Encodes one JSON value and terminates it with the newline the upstream encoders append.</summary>
    public static string Write(Action<Utf8JsonWriter> write, bool indented)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = indented, IndentCharacter = ' ', IndentSize = 2, NewLine = "\n" }))
        {
            write(writer);
            writer.Flush();
        }
        return Encoding.UTF8.GetString(buffer.WrittenSpan) + "\n";
    }
}
