using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.ClientHost;

/// <summary>
/// Temporary adapter between the carrier-neutral ClientHost contracts and the legacy TS1 session
/// runtime that is removed with the TS1 transport.
/// </summary>
internal static class ClientHostLegacyRuntimeAdapter
{
    internal static Ts1SessionRuntimeOptions ToSessionOptions(ClientRuntimeOptions options, Ts1SessionOptions? sessionOptions = null) => new()
    {
        PreferredCarrier = options.PreferredCarrier is { } kind ? ToLegacyCarrier(kind) : null,
        SessionOptions = sessionOptions ?? new Ts1SessionOptions(),
        TickIntervalMs = options.TickIntervalMs,
        NoProgressTimeoutMs = options.NoProgressTimeoutMs,
        SwitchWindowMs = options.SwitchWindowMs,
        MaxSwitchesPerWindow = options.MaxSwitchesPerWindow,
        MaxConnectRounds = options.MaxConnectRounds,
        InitialBackoffMs = options.InitialBackoffMs,
        MaxBackoffMs = options.MaxBackoffMs,
        StableConnectionMs = options.StableConnectionMs,
        ConnectTimeoutMs = options.ConnectTimeoutMs,
    };

    internal static ClientRuntimeState ToNeutral(Ts1RuntimeState state) => state switch
    {
        Ts1RuntimeState.Idle => ClientRuntimeState.Idle,
        Ts1RuntimeState.Connecting => ClientRuntimeState.Connecting,
        Ts1RuntimeState.Connected => ClientRuntimeState.Connected,
        Ts1RuntimeState.Reconnecting => ClientRuntimeState.Reconnecting,
        Ts1RuntimeState.Unavailable => ClientRuntimeState.Unavailable,
        Ts1RuntimeState.Faulted => ClientRuntimeState.Faulted,
        Ts1RuntimeState.Closed => ClientRuntimeState.Closed,
        _ => throw new ArgumentOutOfRangeException(nameof(state), state, "Unknown legacy runtime state."),
    };

    internal static ClientCarrierKind? ToNeutral(Ts1CarrierKind? kind) => kind switch
    {
        null => null,
        Ts1CarrierKind.QuicHttp3 => ClientCarrierKind.Http3,
        Ts1CarrierKind.T1TlsHttp2 => ClientCarrierKind.TlsHttp2,
        Ts1CarrierKind.QuicNative => ClientCarrierKind.NativeQuic,
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "Unknown legacy carrier kind."),
    };

    private static Ts1CarrierKind ToLegacyCarrier(ClientCarrierKind kind) => kind switch
    {
        ClientCarrierKind.Http3 => Ts1CarrierKind.QuicHttp3,
        ClientCarrierKind.TlsHttp2 => Ts1CarrierKind.T1TlsHttp2,
        ClientCarrierKind.NativeQuic => Ts1CarrierKind.QuicNative,
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "The legacy TS1 runtime does not support this carrier kind."),
    };
}
