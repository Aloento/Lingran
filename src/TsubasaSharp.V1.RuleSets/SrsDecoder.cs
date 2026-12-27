using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Numerics;
using System.Text;

namespace TsubasaSharp.V1.RuleSets;

internal sealed class DecodeBudget
{
    private readonly Stopwatch _clock = Stopwatch.StartNew();

    public DecodeBudget(RuleSetLimits limits) => Limits = limits;

    public RuleSetLimits Limits { get; }
    public int Rules { get; private set; }
    public int DefaultRules { get; private set; }
    public int LogicalRules { get; private set; }
    public int Strings { get; private set; }
    public int SetEntries { get; private set; }
    public int MatcherKeys { get; private set; }
    public int MatcherNodes { get; private set; }
    public int Regexes { get; private set; }
    public int MaxObservedDepth { get; private set; }
    public long AccountedMemory { get; private set; }
    public int AdGuardWildcardPatterns { get; private set; }
    public int AdGuardWildcardCharacters { get; private set; }

    public void Rule(int depth, bool logical)
    {
        CheckTime();
        if (depth > MaxObservedDepth) MaxObservedDepth = depth;
        if (logical) LogicalRules++; else DefaultRules++;
        ReserveMemory(256, "rule node");
        if (++Rules > Limits.MaxRules) Limit("rule count exceeds MaxRules.");
    }

    public void ReserveRules(ulong count)
    {
        CheckCount(count, Limits.MaxRules - Rules, "rule count", "MaxRules");
    }

    public void ReserveStrings(ulong count)
    {
        CheckCount(count, Limits.MaxStrings - Strings, "string entry count", "MaxStrings");
        Strings += (int)count;
        ReserveMemory(checked(24UL + count * 8UL), "string list slots");
    }

    public void ReserveSetEntries(ulong count)
    {
        CheckCount(count, Limits.MaxSetEntries - SetEntries, "set entry count", "MaxSetEntries");
        SetEntries += (int)count;
        ReserveMemory(checked(count * 24UL), "set entries");
    }

    public void ReserveMatcherNodes(ulong count)
    {
        CheckCount(count, Limits.MaxMatcherNodes - MatcherNodes, "matcher node count", "MaxMatcherNodes");
        MatcherNodes += (int)count;
        ReserveMemory(checked(count * 32UL), "matcher nodes");
    }

    public void ReserveMatcherKeys(ulong count)
    {
        CheckCount(count, Limits.MaxMatcherKeys - MatcherKeys, "matcher key count", "MaxMatcherKeys");
        MatcherKeys += (int)count;
        ReserveMemory(checked(count * 128UL), "matcher keys");
    }

    public void Regex()
    {
        CheckTime();
        if (++Regexes > Limits.MaxRegexes) Limit("regex count exceeds MaxRegexes.");
    }

    public void ReserveMemory(ulong bytes, string what)
    {
        if (bytes > (ulong)int.MaxValue || bytes > (ulong)(Limits.MaxAccountedMemoryBytes - AccountedMemory))
        {
            Limit("accounted memory exceeds MaxAccountedMemoryBytes while reserving " + what + ".");
        }

        AccountedMemory += (long)bytes;
    }

    public void ReserveAdGuardWildcard(int characters)
    {
        CheckTime();
        if (AdGuardWildcardPatterns >= Limits.MaxAdGuardWildcardPatterns)
        {
            Limit("wildcard AdGuard key count exceeds MaxAdGuardWildcardPatterns.");
        }

        if (characters > Limits.MaxAdGuardWildcardCharacters - AdGuardWildcardCharacters)
        {
            Limit("wildcard AdGuard key characters exceed MaxAdGuardWildcardCharacters.");
        }

        AdGuardWildcardPatterns++;
        AdGuardWildcardCharacters += characters;
    }

    public void CheckTime()
    {
        if (_clock.Elapsed > Limits.MaxElapsed)
        {
            Limit("decoding/compilation exceeded MaxElapsed.");
        }
    }

    private static void CheckCount(ulong count, int remaining, string what, string limitName)
    {
        if (count > (ulong)Math.Max(0, remaining) || count > int.MaxValue)
        {
            Limit(what + " exceeds " + limitName + ".");
        }
    }

    private static void Limit(string message)
    {
        throw new RuleSetFormatException(RuleSetErrorCode.LimitExceeded, message);
    }
}

internal ref struct SrsCursor
{
    private readonly ReadOnlySpan<byte> _data;
    private readonly DecodeBudget _budget;
    private int _position;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public SrsCursor(ReadOnlySpan<byte> data, DecodeBudget budget)
    {
        _data = data;
        _budget = budget;
        _position = 0;
    }

    public int Position => _position;
    public int Remaining => _data.Length - _position;
    private RuleSetLimits Limits => _budget.Limits;

    public byte ReadByte(string field)
    {
        _budget.CheckTime();
        if (_position >= _data.Length)
        {
            throw Error(RuleSetErrorCode.Truncated, "Unexpected end of decompressed data while reading " + field + ".");
        }

        return _data[_position++];
    }

    public bool ReadBool(string field)
    {
        byte value = ReadByte(field);
        if (value > 1)
        {
            throw Error(RuleSetErrorCode.InvalidBoolean, "Boolean field " + field + " must be 0 or 1.");
        }

        return value == 1;
    }

    public ushort ReadUInt16Be(string field)
    {
        if (Remaining < 2) throw Error(RuleSetErrorCode.Truncated, "Truncated 16-bit value for " + field + ".");
        ushort value = BinaryPrimitives.ReadUInt16BigEndian(_data.Slice(_position, 2));
        _position += 2;
        return value;
    }

    public ulong ReadUInt64Be(string field)
    {
        if (Remaining < 8) throw Error(RuleSetErrorCode.Truncated, "Truncated 64-bit value for " + field + ".");
        ulong value = BinaryPrimitives.ReadUInt64BigEndian(_data.Slice(_position, 8));
        _position += 8;
        return value;
    }

    /// <summary>Canonical unsigned LEB128 for a ulong: at most 10 bytes, no overlong encoding.</summary>
    public ulong ReadVarUInt(string field)
    {
        _budget.CheckTime();
        ulong result = 0;
        for (int i = 0; i < 10; i++)
        {
            byte b = ReadByte(field);
            if (i == 9 && (b & 0xFE) != 0)
            {
                throw Error(RuleSetErrorCode.MalformedVarint, "Varint for " + field + " overflows 64 bits.");
            }

            if ((b & 0x80) == 0)
            {
                if (i > 0 && b == 0)
                {
                    throw Error(RuleSetErrorCode.MalformedVarint, "Non-canonical (overlong) varint for " + field + ".");
                }

                return result | ((ulong)b << (i * 7));
            }

            result |= (ulong)(b & 0x7F) << (i * 7);
        }

        throw Error(RuleSetErrorCode.MalformedVarint, "Varint for " + field + " exceeds 10 bytes.");
    }

    public int ReadCount(string field, int maxCount, RuleSetErrorCode code = RuleSetErrorCode.InvalidStructure)
    {
        ulong count = ReadVarUInt(field);
        if (count > (ulong)maxCount)
        {
            throw Error(RuleSetErrorCode.LimitExceeded, "Count for " + field + " exceeds its configured limit.");
        }

        return (int)count;
    }

    public ReadOnlySpan<byte> ReadBytes(int length, string field)
    {
        if (length < 0 || length > Remaining)
        {
            throw Error(RuleSetErrorCode.Truncated, "Truncated byte sequence for " + field + ".");
        }

        ReadOnlySpan<byte> slice = _data.Slice(_position, length);
        _position += length;
        return slice;
    }

    public string ReadString(string field)
    {
        ulong length = ReadVarUInt(field + " length");
        if (length > (ulong)Limits.MaxStringLength)
        {
            throw Error(RuleSetErrorCode.LimitExceeded, "String for " + field + " exceeds MaxStringLength.");
        }

        ReadOnlySpan<byte> bytes = ReadBytes((int)length, field);
        _budget.ReserveMemory(checked(24UL + length * 2UL), "decoded string " + field);
        try
        {
            return StrictUtf8.GetString(bytes);
        }
        catch (DecoderFallbackException ex)
        {
            throw Error(RuleSetErrorCode.InvalidUtf8, "Invalid UTF-8 in " + field + ".", ex);
        }
    }

    public RuleSetFormatException Error(RuleSetErrorCode code, string message, Exception? inner = null)
    {
        return new RuleSetFormatException(code, message + " (byte " + _position + ")", inner) { ByteOffset = _position };
    }
}

internal static class SrsV5Decoder
{
    private const int MaxMatcherKeyBytes = 4096;

    public static CompiledRuleSet Decode(ReadOnlyMemory<byte> encoded, RuleSetLimits limits)
    {
        limits.Validate();
        DecodeBudget budget = new(limits);
        ArraySegment<byte> raw = Decompress(encoded, limits, budget);
        SrsCursor cursor = new(raw.AsSpan(), budget);
        ulong countValue = cursor.ReadVarUInt("rule count");
        budget.ReserveRules(countValue);
        int count = (int)countValue;
        List<CompiledRule> rules = new(Math.Min(count, 1024));
        for (int i = 0; i < count; i++)
        {
            try
            {
                RuleNode node = ReadRule(ref cursor, budget, 0);
                rules.Add(new CompiledRule(i, node));
            }
            catch (RuleSetFormatException ex)
            {
                ex.RuleIndex ??= i;
                throw;
            }
        }

        if (cursor.Remaining != 0)
        {
            throw cursor.Error(RuleSetErrorCode.TrailingBytes, "Unconsumed trailing bytes after the declared rule count.");
        }

        RuleSetStatistics stats = new(
            budget.Rules,
            budget.DefaultRules,
            budget.LogicalRules,
            budget.MaxObservedDepth,
            budget.MatcherKeys,
            budget.SetEntries,
            budget.Strings,
            budget.Regexes);
        return new CompiledRuleSet(rules.AsReadOnly(), stats);
    }

    private static ArraySegment<byte> Decompress(ReadOnlyMemory<byte> inputMemory, RuleSetLimits limits, DecodeBudget budget)
    {
        ReadOnlySpan<byte> input = inputMemory.Span;
        if (input.Length < 3)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.Truncated, "Input is shorter than the SRS magic.");
        }

        if (input[0] != (byte)'S' || input[1] != (byte)'R' || input[2] != (byte)'S')
        {
            throw new RuleSetFormatException(RuleSetErrorCode.InvalidMagic, "Magic must be 'SRS'; other formats are not accepted.");
        }

        if (input.Length < 4)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.Truncated, "Missing SRS version byte.");
        }

        if (input[3] != 5)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.UnsupportedVersion, "Only SRS version 5 is accepted; got version " + input[3] + ".");
        }

        if (input.Length > limits.MaxCompressedBytes)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.LimitExceeded, "Compressed input exceeds MaxCompressedBytes.");
        }

        if (input.Length == 4)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.Truncated, "Missing zlib payload.");
        }

        int compressedLength = input.Length - 4;
        // Feed the zlib decoder one byte per read. ZLibStream otherwise buffers input ahead and
        // can hide trailing bytes, so source.Position would not identify the exact stream end.
        // ExactReadStream keeps a view of the caller's memory instead of copying the payload.
        using ExactReadStream source = new(inputMemory[4..]);
        using ZLibStream zlib = new(source, CompressionMode.Decompress, leaveOpen: true);
        int initialCapacity = Math.Min(limits.MaxDecompressedBytes, Math.Max(1024, Math.Min(compressedLength * 4, 64 * 1024)));
        budget.ReserveMemory((ulong)initialCapacity, "decompression buffer");
        using MemoryStream output = new(initialCapacity);
        byte[] buffer = new byte[64 * 1024];
        try
        {
            int read;
            while ((read = zlib.Read(buffer, 0, buffer.Length)) > 0)
            {
                budget.CheckTime();
                if (output.Length + read > limits.MaxDecompressedBytes)
                {
                    throw new RuleSetFormatException(RuleSetErrorCode.LimitExceeded, "Decompressed input exceeds MaxDecompressedBytes.");
                }

                int needed = checked((int)output.Length + read);
                if (needed > output.Capacity)
                {
                    int grownCapacity = Math.Min(limits.MaxDecompressedBytes, Math.Max(needed, checked(output.Capacity * 2)));
                    if (grownCapacity < needed)
                    {
                        throw new RuleSetFormatException(RuleSetErrorCode.LimitExceeded, "Decompressed input exceeds MaxDecompressedBytes.");
                    }

                    budget.ReserveMemory((ulong)(grownCapacity - output.Capacity), "decompression buffer growth");
                    output.Capacity = grownCapacity;
                    if (output.Capacity > grownCapacity)
                    {
                        budget.ReserveMemory((ulong)(output.Capacity - grownCapacity), "decompression buffer rounding");
                    }
                }

                output.Write(buffer, 0, read);
                long produced = output.Length;
                if (produced > 64 * 1024 && produced > (long)compressedLength * limits.MaxDecompressionRatio)
                {
                    throw new RuleSetFormatException(RuleSetErrorCode.LimitExceeded, "Decompression ratio exceeds MaxDecompressionRatio.");
                }
            }
        }
        catch (RuleSetFormatException)
        {
            throw;
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.InvalidCompression, "Invalid or truncated zlib payload: " + ex.Message, ex);
        }

        if (source.Consumed != compressedLength)
        {
            throw new RuleSetFormatException(RuleSetErrorCode.TrailingBytes, "Unconsumed trailing bytes after the zlib stream.");
        }

        // ZLibStream may return EOF without validating or even consuming the Adler-32 trailer
        // when the underlying stream itself ends. Check the trailer independently: this
        // rejects truncated streams and checksum corruption as well as corrupt deflate data.
        if (input.Length < 6 || BinaryPrimitives.ReadUInt32BigEndian(input[^4..]) != Adler32(output.GetBuffer().AsSpan(0, checked((int)output.Length))))
        {
            throw new RuleSetFormatException(RuleSetErrorCode.InvalidCompression, "Invalid or incomplete zlib Adler-32 trailer.");
        }

        if (!output.TryGetBuffer(out ArraySegment<byte> result))
        {
            throw new InvalidOperationException("MemoryStream unexpectedly exposed no buffer.");
        }

        return result;
    }

    private static uint Adler32(ReadOnlySpan<byte> data)
    {
        const uint Modulus = 65521;
        uint a = 1;
        uint b = 0;
        int offset = 0;
        while (offset < data.Length)
        {
            int chunk = Math.Min(data.Length - offset, 5552);
            ReadOnlySpan<byte> part = data.Slice(offset, chunk);
            foreach (byte value in part)
            {
                a += value;
                b += a;
            }

            a %= Modulus;
            b %= Modulus;
            offset += chunk;
        }

        return (b << 16) | a;
    }

    private sealed class ExactReadStream : Stream
    {
        private readonly ReadOnlyMemory<byte> _data;
        private int _position;

        public ExactReadStream(ReadOnlyMemory<byte> data) => _data = data;

        public int Consumed => _position;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _data.Length;
        public override long Position { get => _position; set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (count <= 0 || _position >= _data.Length) return 0;
            buffer[offset] = _data.Span[_position++];
            return 1;
        }

        public override int Read(Span<byte> buffer)
        {
            if (buffer.IsEmpty || _position >= _data.Length) return 0;
            buffer[0] = _data.Span[_position++];
            return 1;
        }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private static RuleNode ReadRule(ref SrsCursor cursor, DecodeBudget budget, int logicalDepth)
    {
        byte type = cursor.ReadByte("rule type");
        if (type == 0)
        {
            budget.Rule(logicalDepth, logical: false);
            return ReadDefaultRule(ref cursor, budget);
        }

        if (type != 1)
        {
            throw cursor.Error(RuleSetErrorCode.UnknownRuleType, "Unknown rule type " + type + ".");
        }

        int depth = logicalDepth + 1;
        if (depth > budget.Limits.MaxLogicalDepth)
        {
            throw cursor.Error(RuleSetErrorCode.LimitExceeded, "Logical nesting exceeds MaxLogicalDepth.");
        }

        budget.Rule(depth, logical: true);
        byte mode = cursor.ReadByte("logical mode");
        if (mode > 1)
        {
            throw cursor.Error(RuleSetErrorCode.UnknownEnum, "Unknown logical mode " + mode + ".");
        }

        ulong childCount = cursor.ReadVarUInt("logical child count");
        budget.ReserveRules(childCount);
        budget.ReserveMemory(checked(childCount * 8UL), "rule child references");
        RuleNode[] children = new RuleNode[(int)childCount];
        for (int i = 0; i < children.Length; i++)
        {
            children[i] = ReadRule(ref cursor, budget, depth);
        }

        bool invert = cursor.ReadBool("logical invert");
        return new LogicalRuleNode { IsAnd = mode == 0, Children = children, Invert = invert };
    }

    private static RuleNode ReadDefaultRule(ref SrsCursor cursor, DecodeBudget budget)
    {
        RuleSetLimits limits = budget.Limits;
        HashSet<byte> seen = new();
        HashSet<string>? exact = null;
        HashSet<string>? suffixAny = null;
        HashSet<string>? suffixStrict = null;
        string[]? keywords = null;
        System.Text.RegularExpressions.Regex[]? domainRegexes = null;
        AdGuardMatcher? adguard = null;
        bool hasStandardDomain = false;
        IpRangeSet? sourceIps = null;
        IpRangeSet? destinationIps = null;
        PortSet? sourcePorts = null;
        PortSet? destinationPorts = null;
        ushort[]? queryTypes = null;
        string[]? networks = null;
        string[]? processNames = null;
        string[]? processPaths = null;
        string[]? packageNames = null;
        string[]? wifiSsids = null;
        string[]? wifiBssids = null;
        System.Text.RegularExpressions.Regex[]? processPathRegexes = null;
        System.Text.RegularExpressions.Regex[]? packageNameRegexes = null;
        NetworkType[]? networkTypes = null;
        bool isExpensive = false;
        bool isConstrained = false;
        InterfaceAddressCondition[]? interfaceAddresses = null;
        IpRangeSet? defaultInterfaceIps = null;

        while (true)
        {
            byte item = cursor.ReadByte("rule item");
            budget.CheckTime();
            if (item == 0xFF)
            {
                break;
            }

            try
            {
                if (!seen.Add(item))
                {
                    throw cursor.Error(RuleSetErrorCode.InvalidStructure, "Duplicate rule item " + item + ".");
                }

                switch (item)
                {
                case 0:
                    queryTypes = ReadUInt16List(ref cursor, "query_type", budget);
                    break;
                case 1:
                    networks = ReadStringList(ref cursor, "network", budget, validateNetwork: true);
                    break;
                case 2:
                {
                    List<byte[]> keys = ReadMatcherKeys(ref cursor, budget, "domain matcher");
                    if (keys.Count > 0)
                    {
                        exact = new(StringComparer.Ordinal);
                        suffixAny = new(StringComparer.Ordinal);
                        suffixStrict = new(StringComparer.Ordinal);
                        foreach (byte[] key in keys)
                        {
                            if (!DomainConditionSet.TryAddDecodedKey(key, exact, suffixAny, suffixStrict))
                            {
                                throw cursor.Error(RuleSetErrorCode.InvalidDomainPattern, "Malformed domain matcher key.");
                            }
                        }

                        hasStandardDomain = true;
                    }

                    break;
                }
                case 3:
                    keywords = ReadKeywordList(ref cursor, "domain_keyword", budget);
                    break;
                case 4:
                {
                    string[]? patterns = ReadStringList(ref cursor, "domain_regex", budget);
                    domainRegexes = CompileRegexList(patterns, budget);
                    break;
                }
                case 5:
                    sourceIps = ReadIpSet(ref cursor, "source_ip_cidr", budget);
                    break;
                case 6:
                    destinationIps = ReadIpSet(ref cursor, "ip_cidr", budget);
                    break;
                case 7:
                {
                    ushort[]? ports = ReadUInt16List(ref cursor, "source_port", budget);
                    if (ports != null) sourcePorts = PortsToSet(ports);
                    break;
                }
                case 8:
                {
                    string[]? ranges = ReadStringList(ref cursor, "source_port_range", budget);
                    if (ranges != null) sourcePorts = MergePorts(sourcePorts, ParsePortRanges(ranges, ref cursor, budget));
                    break;
                }
                case 9:
                {
                    ushort[]? ports = ReadUInt16List(ref cursor, "port", budget);
                    if (ports != null) destinationPorts = PortsToSet(ports);
                    break;
                }
                case 10:
                {
                    string[]? ranges = ReadStringList(ref cursor, "port_range", budget);
                    if (ranges != null) destinationPorts = MergePorts(destinationPorts, ParsePortRanges(ranges, ref cursor, budget));
                    break;
                }
                case 11:
                    processNames = ReadStringList(ref cursor, "process_name", budget);
                    break;
                case 12:
                    processPaths = ReadStringList(ref cursor, "process_path", budget);
                    break;
                case 13:
                    packageNames = ReadStringList(ref cursor, "package_name", budget);
                    break;
                case 14:
                    wifiSsids = ReadStringList(ref cursor, "wifi_ssid", budget);
                    break;
                case 15:
                    wifiBssids = ReadStringList(ref cursor, "wifi_bssid", budget);
                    break;
                case 16:
                {
                    if (!limits.AllowProvisionalAdGuard)
                    {
                        throw cursor.Error(RuleSetErrorCode.UnsupportedFeature,
                            "AdGuard domain matcher (tag 16) has no publicly verified v5 semantics; decoding is disabled by default. AllowProvisionalAdGuard is an explicit, PROVISIONAL opt-in.");
                    }

                    List<byte[]> keys = ReadMatcherKeys(ref cursor, budget, "adguard matcher");
                    if (keys.Count > 0)
                    {
                        AdGuardMatcher matcher = new();
                        foreach (byte[] key in keys)
                        {
                            if (!matcher.TryAddKey(key, budget))
                            {
                                throw cursor.Error(RuleSetErrorCode.InvalidDomainPattern, "Malformed AdGuard domain matcher key.");
                            }
                        }

                        adguard = matcher;
                    }

                    break;
                }
                case 17:
                {
                    string[]? patterns = ReadStringList(ref cursor, "process_path_regex", budget);
                    processPathRegexes = CompileRegexList(patterns, budget);
                    break;
                }
                case 18:
                    networkTypes = ReadNetworkTypes(ref cursor, budget);
                    break;
                case 19:
                    isExpensive = true;
                    break;
                case 20:
                    isConstrained = true;
                    break;
                case 21:
                    interfaceAddresses = ReadInterfaceAddressMap(ref cursor, budget);
                    break;
                case 22:
                    defaultInterfaceIps = ReadPrefixList(ref cursor, "default_interface_address", budget);
                    break;
                case 23:
                {
                    string[]? patterns = ReadStringList(ref cursor, "package_name_regex", budget);
                    packageNameRegexes = CompileRegexList(patterns, budget);
                    break;
                }
                    default:
                        throw cursor.Error(RuleSetErrorCode.UnknownRuleItem, "Unknown rule item " + item + ".");
                }
            }
            catch (RuleSetFormatException ex)
            {
                ex.Field ??= ItemFieldName(item);
                ex.ByteOffset ??= cursor.Position;
                throw;
            }
        }

        bool invert = cursor.ReadBool("default invert");
        DomainConditionSet? domains = null;
        if (hasStandardDomain)
        {
            domains = new DomainConditionSet(
                exact ?? new(StringComparer.Ordinal),
                suffixAny ?? new(StringComparer.Ordinal),
                suffixStrict ?? new(StringComparer.Ordinal),
                keywords == null ? [] : keywords.Select(k => k.ToLowerInvariant()).ToArray(),
                domainRegexes ?? []);
        }
        else if (keywords != null || domainRegexes != null)
        {
            domains = new DomainConditionSet(
                new(StringComparer.Ordinal),
                new(StringComparer.Ordinal),
                new(StringComparer.Ordinal),
                keywords == null ? [] : keywords.Select(k => k.ToLowerInvariant()).ToArray(),
                domainRegexes ?? []);
        }

        return new DefaultRuleNode
        {
            Invert = invert,
            Domains = domains,
            AdGuard = adguard,
            DestinationIps = destinationIps,
            SourceIps = sourceIps,
            DestinationPorts = destinationPorts,
            SourcePorts = sourcePorts,
            QueryTypes = queryTypes,
            Networks = networks,
            ProcessNames = processNames,
            ProcessPaths = processPaths,
            PackageNames = packageNames,
            WifiSsids = wifiSsids,
            WifiBssids = wifiBssids?.Select(b => b.ToLowerInvariant()).ToArray(),
            ProcessPathRegexes = processPathRegexes,
            PackageNameRegexes = packageNameRegexes,
            NetworkTypes = networkTypes,
            IsExpensive = isExpensive,
            IsConstrained = isConstrained,
            InterfaceAddresses = interfaceAddresses,
            DefaultInterfaceIps = defaultInterfaceIps,
        };
    }

    private static string ItemFieldName(byte item) => item switch
    {
        0 => "query_type", 1 => "network", 2 => "domain", 3 => "domain_keyword", 4 => "domain_regex",
        5 => "source_ip_cidr", 6 => "ip_cidr", 7 => "source_port", 8 => "source_port_range",
        9 => "port", 10 => "port_range", 11 => "process_name", 12 => "process_path",
        13 => "package_name", 14 => "wifi_ssid", 15 => "wifi_bssid", 16 => "adguard",
        17 => "process_path_regex", 18 => "network_type", 19 => "network_is_expensive",
        20 => "network_is_constrained", 21 => "network_interface_address",
        22 => "default_interface_address", 23 => "package_name_regex",
        _ => "rule." + item,
    };

    private static string[]? ReadStringList(ref SrsCursor cursor, string field, DecodeBudget budget, bool validateNetwork = false)
    {
        ulong count = cursor.ReadVarUInt(field + " count");
        budget.ReserveStrings(count);
        if (count == 0) return null;
        string[] values = new string[(int)count];
        for (int i = 0; i < values.Length; i++)
        {
            string value = cursor.ReadString(field);
            if (validateNetwork && value is not ("tcp" or "udp"))
            {
                throw cursor.Error(RuleSetErrorCode.InvalidNetwork, "Unsupported network value; only 'tcp' and 'udp' are accepted.");
            }

            values[i] = value;
        }

        return values;
    }

    private static string[]? ReadKeywordList(ref SrsCursor cursor, string field, DecodeBudget budget)
    {
        string[]? values = ReadStringList(ref cursor, field, budget);
        if (values == null) return null;
        for (int i = 0; i < values.Length; i++) values[i] = values[i].ToLowerInvariant();
        return values;
    }

    private static ushort[]? ReadUInt16List(ref SrsCursor cursor, string field, DecodeBudget budget)
    {
        ulong count = cursor.ReadVarUInt(field + " count");
        budget.ReserveSetEntries(count);
        if (count == 0) return null;
        ushort[] values = new ushort[(int)count];
        for (int i = 0; i < values.Length; i++) values[i] = cursor.ReadUInt16Be(field);
        return values;
    }

    private static NetworkType[]? ReadNetworkTypes(ref SrsCursor cursor, DecodeBudget budget)
    {
        ulong count = cursor.ReadVarUInt("network_type count");
        budget.ReserveSetEntries(count);
        if (count == 0) return null;
        NetworkType[] values = new NetworkType[(int)count];
        for (int i = 0; i < values.Length; i++)
        {
            byte value = cursor.ReadByte("network_type");
            if (value > 3) throw cursor.Error(RuleSetErrorCode.UnknownEnum, "Unknown network_type value " + value + ".");
            values[i] = (NetworkType)value;
        }

        return values;
    }

    private static System.Text.RegularExpressions.Regex[]? CompileRegexList(string[]? patterns, DecodeBudget budget)
    {
        if (patterns == null) return null;
        System.Text.RegularExpressions.Regex[] regexes = new System.Text.RegularExpressions.Regex[patterns.Length];
        for (int i = 0; i < patterns.Length; i++)
        {
            regexes[i] = RegexFactory.Compile(patterns[i], budget.Limits, budget);
        }

        return regexes;
    }

    private static PortSet PortsToSet(ushort[] ports)
    {
        List<PortRange> ranges = new(ports.Length);
        foreach (ushort port in ports) ranges.Add(new PortRange(port, port));
        return PortSet.FromRanges(ranges);
    }

    private static List<PortRange> ParsePortRanges(string[] ranges, ref SrsCursor cursor, DecodeBudget budget)
    {
        budget.CheckTime();
        budget.ReserveSetEntries((ulong)ranges.Length);
        List<PortRange> result = new(ranges.Length);
        foreach (string text in ranges)
        {
            budget.CheckTime();
            result.Add(PortSet.ParseRange(text));
        }

        return result;
    }

    private static PortSet MergePorts(PortSet? existing, List<PortRange> more)
    {
        List<PortRange> combined = new();
        if (existing != null) combined.AddRange(existing.Ranges);
        combined.AddRange(more);
        return PortSet.FromRanges(combined);
    }

    private static IpRangeSet? ReadIpSet(ref SrsCursor cursor, string field, DecodeBudget budget)
    {
        byte version = cursor.ReadByte(field + " version");
        if (version != 1)
        {
            throw cursor.Error(RuleSetErrorCode.InvalidIpSet, "Unsupported IP set version " + version + ".");
        }

        ulong rawCount = cursor.ReadUInt64Be(field + " range count");
        budget.ReserveSetEntries(rawCount);
        if (rawCount == 0) return null;
        List<IpRange> ranges = new();
        for (ulong i = 0; i < rawCount; i++)
        {
            budget.CheckTime();
            int fromLength = ReadAddressLength(ref cursor, field + " range from");
            UInt128 from = IpParsing.ReadBytes(cursor.ReadBytes(fromLength, field + " range from"));
            int toLength = ReadAddressLength(ref cursor, field + " range to");
            if (toLength != fromLength)
            {
                throw cursor.Error(RuleSetErrorCode.InvalidIpSet, "IP range endpoints use different address families.");
            }

            UInt128 to = IpParsing.ReadBytes(cursor.ReadBytes(toLength, field + " range to"));
            if (from > to)
            {
                throw cursor.Error(RuleSetErrorCode.InvalidIpSet, "IP range start exceeds end.");
            }

            ranges.Add(IpParsing.Range(fromLength == 16, from, to));
        }

        return IpRangeSet.FromRanges(ranges);
    }

    private static int ReadAddressLength(ref SrsCursor cursor, string field)
    {
        ulong value = cursor.ReadVarUInt(field + " length");
        if (value != 4 && value != 16)
        {
            throw cursor.Error(RuleSetErrorCode.InvalidIpSet, "IP address byte length must be 4 or 16.");
        }

        return (int)value;
    }

    private static IpRangeSet? ReadPrefixList(ref SrsCursor cursor, string field, DecodeBudget budget)
    {
        ulong count = cursor.ReadVarUInt(field + " count");
        budget.ReserveSetEntries(count);
        if (count == 0) return null;
        List<IpRange> ranges = new();
        for (ulong i = 0; i < count; i++)
        {
            ranges.Add(ReadPrefix(ref cursor, field));
        }

        return IpRangeSet.FromRanges(ranges);
    }

    private static IpRange ReadPrefix(ref SrsCursor cursor, string field)
    {
        int length = ReadAddressLength(ref cursor, field + " prefix addr");
        UInt128 address = IpParsing.ReadBytes(cursor.ReadBytes(length, field + " prefix addr"));
        byte bits = cursor.ReadByte(field + " prefix bits");
        return IpParsing.PrefixRange(length == 16, address, bits);
    }

    private static InterfaceAddressCondition[]? ReadInterfaceAddressMap(ref SrsCursor cursor, DecodeBudget budget)
    {
        ulong count = cursor.ReadVarUInt("network_interface_address count");
        budget.ReserveSetEntries(count);
        if (count == 0) return null;
        HashSet<NetworkType> seen = new();
        InterfaceAddressCondition[] result = new InterfaceAddressCondition[(int)count];
        for (int i = 0; i < result.Length; i++)
        {
            byte type = cursor.ReadByte("network_interface_address type");
            if (type > 3) throw cursor.Error(RuleSetErrorCode.UnknownEnum, "Unknown interface address network type " + type + ".");
            NetworkType networkType = (NetworkType)type;
            if (!seen.Add(networkType))
            {
                throw cursor.Error(RuleSetErrorCode.InvalidStructure, "Duplicate network_interface_address map key.");
            }

            IpRangeSet? set = ReadPrefixList(ref cursor, "network_interface_address prefixes", budget);
            if (set == null)
            {
                throw cursor.Error(RuleSetErrorCode.InvalidStructure, "network_interface_address entry has no prefixes.");
            }

            result[i] = new InterfaceAddressCondition { Type = networkType, Addresses = set };
        }

        return result;
    }

    private static List<byte[]> ReadMatcherKeys(ref SrsCursor cursor, DecodeBudget budget, string field)
    {
        byte kind = cursor.ReadByte(field + " kind");
        if (kind != 0)
        {
            throw cursor.Error(RuleSetErrorCode.InvalidDomainMatcher, "Unsupported domain matcher kind " + kind + ".");
        }

        ulong maxWords = ((ulong)budget.Limits.MaxMatcherNodes + 63) / 64 + 1;
        ulong leavesWords = cursor.ReadVarUInt(field + " leaves word count");
        if (leavesWords > maxWords) throw cursor.Error(RuleSetErrorCode.LimitExceeded, "Too many leaves bitmap words.");
        budget.ReserveMemory(checked(leavesWords * 8UL), "matcher leaves bitmap");
        ulong[] leaves = new ulong[(int)leavesWords];
        for (int i = 0; i < leaves.Length; i++) leaves[i] = cursor.ReadUInt64Be(field + " leaves bitmap");
        ulong labelWords = cursor.ReadVarUInt(field + " label bitmap word count");
        if (labelWords > maxWords) throw cursor.Error(RuleSetErrorCode.LimitExceeded, "Too many label bitmap words.");
        budget.ReserveMemory(checked(labelWords * 8UL), "matcher label bitmap");
        ulong[] labelBitmap = new ulong[(int)labelWords];
        for (int i = 0; i < labelBitmap.Length; i++) labelBitmap[i] = cursor.ReadUInt64Be(field + " label bitmap");
        ulong labelsLengthValue = cursor.ReadVarUInt(field + " labels length");
        if (labelsLengthValue > (ulong)budget.Limits.MaxMatcherNodes)
        {
            throw cursor.Error(RuleSetErrorCode.LimitExceeded, "Matcher labels exceed MaxMatcherNodes.");
        }

        int labelsLength = (int)labelsLengthValue;
        ReadOnlySpan<byte> labels = cursor.ReadBytes(labelsLength, field + " labels");
        if (leaves.Length == 0 && labelBitmap.Length == 0 && labelsLength == 0)
        {
            return new List<byte[]>();
        }

        long oneCount = 0;
        foreach (ulong word in labelBitmap) oneCount += BitOperations.PopCount(word);
        if (oneCount == 0)
        {
            throw cursor.Error(RuleSetErrorCode.InvalidDomainMatcher, "Matcher has an invalid number of trie nodes.");
        }

        if (oneCount > budget.Limits.MaxMatcherNodes)
        {
            throw cursor.Error(RuleSetErrorCode.LimitExceeded, "Matcher node count exceeds MaxMatcherNodes.");
        }

        long totalBits = (long)labelBitmap.Length * 64;
        long usedBits = oneCount + labelsLength;
        if (usedBits > totalBits)
        {
            throw cursor.Error(RuleSetErrorCode.InvalidDomainMatcher, "Matcher label bitmap is too small for its labels.");
        }

        int nodeCount = (int)oneCount;
        // A canonical succinct trie has exactly N-1 edge labels and the minimum whole number
        // of 64-bit words for its leaves and its 2N-1 unary degree bits. Extra zero words or
        // high padding bits would give multiple encodings for one trie, so reject them.
        if (labelsLength != nodeCount - 1)
        {
            throw cursor.Error(RuleSetErrorCode.InvalidDomainMatcher, "Matcher labels length must equal node count minus one.");
        }

        if (leavesWords != (ulong)((nodeCount + 63) / 64) || labelWords != (ulong)((2L * nodeCount - 1 + 63) / 64))
        {
            throw cursor.Error(RuleSetErrorCode.InvalidDomainMatcher, "Matcher bitmap word counts are not canonical for the trie size.");
        }

        for (long bit = usedBits; bit < totalBits; bit++)
        {
            if (((labelBitmap[(int)(bit >> 6)] >> (int)(bit & 63)) & 1UL) != 0)
            {
                throw cursor.Error(RuleSetErrorCode.InvalidDomainMatcher, "Label bitmap has padding bits beyond the trie encoding.");
            }
        }

        budget.ReserveMatcherNodes((ulong)nodeCount);
        int[] parent = new int[nodeCount];
        byte[] edge = new byte[nodeCount];
        parent[0] = -1;
        int nextNode = 1;
        int labelIndex = 0;
        long bitIndex = 0;
        for (int node = 0; node < nodeCount; node++)
        {
            int previousEdge = -1;
            while (true)
            {
                if (bitIndex >= usedBits)
                {
                    throw cursor.Error(RuleSetErrorCode.InvalidDomainMatcher, "Matcher label bitmap ends before all nodes are delimited.");
                }

                bool one = ((labelBitmap[(int)(bitIndex >> 6)] >> (int)(bitIndex & 63)) & 1UL) != 0;
                bitIndex++;
                if (one) break;
                if (nextNode >= nodeCount || labelIndex >= labelsLength)
                {
                    throw cursor.Error(RuleSetErrorCode.InvalidDomainMatcher, "Matcher trie edges and labels are inconsistent.");
                }

                int childEdge = labels[labelIndex++];
                if (childEdge <= previousEdge)
                {
                    throw cursor.Error(RuleSetErrorCode.InvalidDomainMatcher, "Sibling labels must be in strictly increasing canonical order.");
                }

                previousEdge = childEdge;
                parent[nextNode] = node;
                edge[nextNode] = (byte)childEdge;
                nextNode++;
            }
        }

        if (bitIndex != usedBits || labelIndex != labelsLength || nextNode != nodeCount)
        {
            throw cursor.Error(RuleSetErrorCode.InvalidDomainMatcher, "Matcher trie is inconsistent with its bitmap/label lengths.");
        }

        long leafTotal = 0;
        foreach (ulong word in leaves) leafTotal += BitOperations.PopCount(word);
        if (leafTotal > budget.Limits.MaxMatcherKeys)
        {
            throw cursor.Error(RuleSetErrorCode.LimitExceeded, "Matcher leaf count exceeds MaxMatcherKeys.");
        }

        if ((long)nodeCount > (long)leaves.Length * 64)
        {
            throw cursor.Error(RuleSetErrorCode.InvalidDomainMatcher, "Leaves bitmap does not cover the trie nodes.");
        }

        budget.ReserveMatcherKeys((ulong)leafTotal);
        for (long bit = nodeCount; bit < (long)leaves.Length * 64; bit++)
        {
            if (((leaves[(int)(bit >> 6)] >> (int)(bit & 63)) & 1UL) != 0)
            {
                throw cursor.Error(RuleSetErrorCode.InvalidDomainMatcher, "Leaves bitmap has bits beyond the trie node count.");
            }
        }

        if (leafTotal == 0)
        {
            throw cursor.Error(RuleSetErrorCode.InvalidDomainMatcher, "Non-canonical matcher has an empty leaf set.");
        }

        List<byte[]> keys = new((int)leafTotal);
        for (int node = 0; node < nodeCount; node++)
        {
            bool isLeaf = ((leaves[node >> 6] >> (node & 63)) & 1UL) != 0;
            if (!isLeaf) continue;
            int length = 0;
            for (int cur = node; cur > 0; cur = parent[cur]) length++;
            if (length == 0 || length > MaxMatcherKeyBytes)
            {
                throw cursor.Error(RuleSetErrorCode.InvalidDomainPattern, "Matcher key length is empty or exceeds the supported bound.");
            }

            byte[] key = new byte[length];
            budget.ReserveMemory((ulong)length, "matcher key bytes");
            int index = length - 1;
            for (int cur = node; cur > 0; cur = parent[cur]) key[index--] = edge[cur];
            keys.Add(key);
        }

        return keys;
    }
}
