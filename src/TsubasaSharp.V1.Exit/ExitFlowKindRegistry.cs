using System.Runtime.CompilerServices;
using TsubasaSharp.TS1.Wire;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Exit;

/// <summary>
/// Process-local, session-scoped ownership hints for exit flow kinds. Services announce the kind they serve at
/// construction so another exit service on the same session can leave that kind's pending flows alone instead of
/// racing to accept and reset them. Actual acceptance is still linearized atomically by
/// <see cref="Ts1Session.TryAcceptFlowAsync"/>; this registry only prevents cross-kind interference.
/// </summary>
internal static class ExitFlowKindRegistry
{
    private static readonly ConditionalWeakTable<Ts1Session, SessionClaims> Sessions = new();

    internal static void Register(Ts1Session session, FlowKind kind)
    {
        SessionClaims claims = Sessions.GetValue(session, static _ => new SessionClaims());
        lock (claims.Sync)
        {
            claims.Kinds.TryGetValue(kind, out int count);
            claims.Kinds[kind] = checked(count + 1);
        }
    }

    internal static void Unregister(Ts1Session session, FlowKind kind)
    {
        if (!Sessions.TryGetValue(session, out SessionClaims? claims))
            return;
        lock (claims.Sync)
        {
            if (!claims.Kinds.TryGetValue(kind, out int count))
                return;
            if (count <= 1)
                claims.Kinds.Remove(kind);
            else
                claims.Kinds[kind] = count - 1;
        }
    }

    /// <summary>True when at least one constructed (not necessarily running) service serves this kind.</summary>
    internal static bool IsClaimed(Ts1Session session, FlowKind kind)
    {
        if (!Sessions.TryGetValue(session, out SessionClaims? claims))
            return false;
        lock (claims.Sync)
            return claims.Kinds.ContainsKey(kind);
    }

    private sealed class SessionClaims
    {
        internal object Sync { get; } = new();
        internal Dictionary<FlowKind, int> Kinds { get; } = new();
    }
}
