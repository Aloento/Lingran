using System.Text.Json;
using System.Text.Json.Serialization;

namespace TsubasaSharp.QuicLook.Probe;

/// <summary>One UDP datagram recorded by the local relay harness JSONL format.</summary>
public sealed record CaptureDatagram(
    [property: JsonPropertyName("t")] double TimeMilliseconds,
    [property: JsonPropertyName("dir")] string Direction,
    [property: JsonPropertyName("len")] int Length,
    [property: JsonPropertyName("hex")] string Hex)
{
    public byte[] ToBytes() => Convert.FromHexString(Hex);

    public static CaptureDatagram FromBytes(double timeMilliseconds, string direction, byte[] bytes) =>
        new(timeMilliseconds, direction, bytes.Length, Convert.ToHexStringLower(bytes));
}

/// <summary>Reads and writes capture JSONL without depending on workspace tooling.</summary>
public static class CaptureFile
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    public static IReadOnlyList<CaptureDatagram> Load(string path)
    {
        var list = new List<CaptureDatagram>();
        foreach (string line in File.ReadLines(path))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            CaptureDatagram? item = JsonSerializer.Deserialize<CaptureDatagram>(line, SerializerOptions);
            if (item is null) throw new InvalidDataException("Capture line is not a JSON object: " + path);
            if (item.Length < 0 || item.Length != item.Hex.Length / 2 || item.Hex.Length % 2 != 0)
                throw new InvalidDataException("Capture line length/hex mismatch in " + path);
            list.Add(item);
        }
        return list;
    }

    public static string Serialize(IEnumerable<CaptureDatagram> datagrams) =>
        string.Concat(datagrams.Select(d => JsonSerializer.Serialize(d, SerializerOptions) + "\n"));

    public static void Save(string path, IEnumerable<CaptureDatagram> datagrams) =>
        File.WriteAllText(path, Serialize(datagrams));
}