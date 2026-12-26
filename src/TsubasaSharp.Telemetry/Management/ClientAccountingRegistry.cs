using TsubasaSharp.Telemetry.Internal;

namespace TsubasaSharp.Telemetry.Management;

/// <summary>
/// Opaque identity of one configured client. <see cref="Revision"/> is a digest or token chosen by
/// the product that changes whenever anything affecting sessions changes (credentials, address
/// filters, refusal policy); it is compared for equality only and is safe to keep in memory,
/// because it never has to contain, and should not contain, raw secrets.
/// </summary>
public sealed record ClientDescriptor
{
    /// <summary>The client's display name; the empty string is the shared-key client.</summary>
    public string Name { get; init; } = "";

    /// <summary>An opaque identity revision; equal revisions mean the same client, different ones force re-keying.</summary>
    public string Revision { get; init; } = "";
}

/// <summary>
/// Live client accounting with upstream reload semantics. Sessions and flows are opened as leases
/// against a client name; their bytes count into the client's totals while they are live and are
/// folded in when they close. <see cref="Reload"/> takes a new client list: an unchanged client
/// keeps its sessions, flows, counters and start time; a client whose opaque revision changed keeps
/// its counters and start time but its sessions and flows are closed; a removed client has its
/// sessions and flows closed and its final counters reported; a new client starts at the current
/// time. All members are thread-safe, and a reload that fails validation changes nothing.
/// </summary>
public sealed class ClientAccountingRegistry
{
    private const int MaxNameLength = 256;
    private const int MaxRevisionLength = 1024;

    private readonly object gate = new();
    private readonly TimeProvider timeProvider;
    private Dictionary<string, Entry> entries = new(StringComparer.Ordinal);

    /// <summary>Creates a registry, optionally pre-populated with clients that start at the current time.</summary>
    public ClientAccountingRegistry(IEnumerable<ClientDescriptor>? initial = null, TimeProvider? timeProvider = null)
    {
        this.timeProvider = timeProvider ?? TimeProvider.System;
        if (initial is null) return;
        List<ClientDescriptor> descriptors = Validate(initial);
        DateTimeOffset now = this.timeProvider.GetUtcNow();
        foreach (ClientDescriptor descriptor in descriptors)
        {
            entries.Add(descriptor.Name, new Entry { Descriptor = descriptor, Since = now });
        }
    }

    /// <summary>The registry's lock object, shared with its leases.</summary>
    internal object Gate => gate;

    /// <summary>Applies a new client list and reports the upstream reload result.</summary>
    /// <exception cref="ArgumentException">The list is invalid; the registry is unchanged.</exception>
    public ClientReloadResult Reload(IEnumerable<ClientDescriptor> clients)
    {
        ArgumentNullException.ThrowIfNull(clients);
        List<ClientDescriptor> descriptors = Validate(clients);
        DateTimeOffset now = timeProvider.GetUtcNow();
        lock (gate)
        {
            var next = new Dictionary<string, Entry>(StringComparer.Ordinal);
            var added = new List<string>();
            var changed = new List<string>();
            var removed = new List<string>();
            var final = new List<FinalUserStat>();
            int sessionsClosed = 0;
            foreach (ClientDescriptor descriptor in descriptors)
            {
                if (!entries.TryGetValue(descriptor.Name, out Entry? old))
                {
                    added.Add(descriptor.Name);
                    next.Add(descriptor.Name, new Entry { Descriptor = descriptor, Since = now });
                    continue;
                }
                if (string.Equals(old.Descriptor.Revision, descriptor.Revision, StringComparison.Ordinal))
                {
                    next.Add(descriptor.Name, old);
                    continue;
                }
                changed.Add(descriptor.Name);
                sessionsClosed += CloseSessionsLocked(old);
                CloseFlowsLocked(old);
                next.Add(descriptor.Name, new Entry
                {
                    Descriptor = descriptor,
                    FromClient = old.FromClient,
                    ToClient = old.ToClient,
                    Since = old.Since,
                });
            }
            foreach (Entry old in entries.Values)
            {
                if (next.ContainsKey(old.Descriptor.Name)) continue;
                removed.Add(old.Descriptor.Name);
                sessionsClosed += CloseSessionsLocked(old);
                CloseFlowsLocked(old);
                final.Add(new FinalUserStat { Name = old.Descriptor.Name, BytesFromClient = old.FromClient, BytesToClient = old.ToClient });
            }
            entries = next;
            added.Sort(StringComparer.Ordinal);
            changed.Sort(StringComparer.Ordinal);
            removed.Sort(StringComparer.Ordinal);
            final.Sort((left, right) => string.CompareOrdinal(left.Name, right.Name));
            return new ClientReloadResult
            {
                Added = added,
                Changed = changed,
                Removed = removed,
                SessionsClosed = sessionsClosed,
                Final = final,
            };
        }
    }

    /// <summary>The clients sorted by name, with live session bytes included and only open flows counted.</summary>
    public IReadOnlyList<UserStat> Users()
    {
        lock (gate)
        {
            var users = new List<UserStat>(entries.Count);
            foreach (Entry entry in entries.Values.OrderBy(static entry => entry.Descriptor.Name, StringComparer.Ordinal))
            {
                ulong from = entry.FromClient;
                ulong to = entry.ToClient;
                foreach (SessionState session in entry.Sessions)
                {
                    from += session.FromClient;
                    to += session.ToClient;
                }
                users.Add(new UserStat
                {
                    Name = entry.Descriptor.Name,
                    Sessions = entry.Sessions.Count,
                    Flows = entry.Flows.Count,
                    BytesFromClient = from,
                    BytesToClient = to,
                    Since = entry.Since,
                });
            }
            return users;
        }
    }

    /// <summary>The open flows of all clients, oldest first.</summary>
    public IReadOnlyList<FlowStat> Flows()
    {
        lock (gate)
        {
            var flows = new List<FlowStat>();
            foreach (Entry entry in entries.Values)
            {
                foreach (FlowState flow in entry.Flows)
                {
                    flows.Add(new FlowStat
                    {
                        User = entry.Descriptor.Name,
                        Kind = flow.Kind,
                        To = flow.To,
                        BytesFromClient = flow.FromClient,
                        BytesToClient = flow.ToClient,
                        Opened = flow.Opened,
                    });
                }
            }
            flows.Sort(static (left, right) => left.Opened.CompareTo(right.Opened));
            return flows;
        }
    }

    /// <summary>Opens a session for a configured client; its bytes are counted while it is live and fold into the client when it closes.</summary>
    /// <exception cref="KeyNotFoundException">No client with that name is configured.</exception>
    public SessionLease OpenSession(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        lock (gate)
        {
            if (!entries.TryGetValue(name, out Entry? entry)) throw new KeyNotFoundException("No client named '" + ErrorText.SingleLine(name, 64) + "'.");
            var state = new SessionState { Entry = entry };
            entry.Sessions.Add(state);
            return new SessionLease(this, state);
        }
    }

    /// <summary>Opens a connection for a configured client; kinds are <c>tcp</c> and <c>udp</c>.</summary>
    /// <exception cref="KeyNotFoundException">No client with that name is configured.</exception>
    /// <exception cref="ArgumentException">The kind is not tcp or udp, or the destination is empty or too long.</exception>
    public FlowLease OpenFlow(string name, string kind, string to)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (kind is not ("tcp" or "udp")) throw new ArgumentException("Flow kind must be 'tcp' or 'udp'.", nameof(kind));
        if (string.IsNullOrEmpty(to) || to.Length > 512 || to.Any(char.IsControl)) throw new ArgumentException("Flow destination is empty, too long or contains control characters.", nameof(to));
        lock (gate)
        {
            if (!entries.TryGetValue(name, out Entry? entry)) throw new KeyNotFoundException("No client named '" + ErrorText.SingleLine(name, 64) + "'.");
            var state = new FlowState { Entry = entry, Kind = kind, To = to, Opened = timeProvider.GetUtcNow() };
            entry.Flows.Add(state);
            return new FlowLease(this, state);
        }
    }

    /// <summary>Closes every open flow of the named client and returns how many were closed; an unknown name closes none.</summary>
    public int CutFlows(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        lock (gate)
        {
            if (!entries.TryGetValue(name, out Entry? entry)) return 0;
            int closed = 0;
            foreach (FlowState flow in entry.Flows)
            {
                if (flow.Closed) continue;
                flow.Closed = true;
                closed++;
            }
            entry.Flows.Clear();
            return closed;
        }
    }

    internal void CloseSession(SessionState state)
    {
        lock (gate)
        {
            if (state.Closed) return;
            state.Closed = true;
            if (state.Entry is { } entry && entry.Sessions.Remove(state))
            {
                entry.FromClient += state.FromClient;
                entry.ToClient += state.ToClient;
            }
            state.Entry = null;
        }
    }

    internal void CloseFlow(FlowState state)
    {
        lock (gate)
        {
            if (state.Closed) return;
            state.Closed = true;
            state.Entry?.Flows.Remove(state);
            state.Entry = null;
        }
    }

    internal void AddSessionBytes(SessionState state, ulong fromClient, ulong toClient)
    {
        if (fromClient == 0 && toClient == 0) return;
        lock (gate)
        {
            if (state.Closed) return;
            state.FromClient += fromClient;
            state.ToClient += toClient;
        }
    }

    internal void AddFlowBytes(FlowState state, ulong fromClient, ulong toClient)
    {
        if (fromClient == 0 && toClient == 0) return;
        lock (gate)
        {
            if (state.Closed) return;
            state.FromClient += fromClient;
            state.ToClient += toClient;
        }
    }

    internal bool SessionClosed(SessionState state)
    {
        lock (gate) return state.Closed;
    }

    internal bool FlowClosed(FlowState state)
    {
        lock (gate) return state.Closed;
    }

    private static List<ClientDescriptor> Validate(IEnumerable<ClientDescriptor> clients)
    {
        var descriptors = new List<ClientDescriptor>();
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (ClientDescriptor? descriptor in clients)
        {
            if (descriptor is null) throw new ArgumentException("A client descriptor must not be null.", nameof(clients));
            string name = descriptor.Name ?? throw new ArgumentException("A client name must not be null.", nameof(clients));
            if (name.Length > MaxNameLength || name.Any(char.IsControl))
                throw new ArgumentException("Client names are limited to 256 characters and must not contain control characters.", nameof(clients));
            string revision = descriptor.Revision ?? throw new ArgumentException("A client revision must not be null.", nameof(clients));
            if (revision.Length > MaxRevisionLength || revision.Any(char.IsControl))
                throw new ArgumentException("Client revisions are limited to 1024 characters and must not contain control characters.", nameof(clients));
            if (!names.Add(name)) throw new ArgumentException("Duplicate client name in reload: " + ErrorText.SingleLine(name, 64), nameof(clients));
            descriptors.Add(descriptor);
        }
        return descriptors;
    }

    private int CloseSessionsLocked(Entry entry)
    {
        int closed = 0;
        foreach (SessionState session in entry.Sessions)
        {
            if (session.Closed) continue;
            session.Closed = true;
            session.Entry = null;
            entry.FromClient += session.FromClient;
            entry.ToClient += session.ToClient;
            closed++;
        }
        entry.Sessions.Clear();
        return closed;
    }

    private static void CloseFlowsLocked(Entry entry)
    {
        foreach (FlowState flow in entry.Flows)
        {
            flow.Closed = true;
            flow.Entry = null;
        }
        entry.Flows.Clear();
    }

    internal sealed class Entry
    {
        public required ClientDescriptor Descriptor;
        public ulong FromClient;
        public ulong ToClient;
        public DateTimeOffset Since;
        public readonly HashSet<SessionState> Sessions = new();
        public readonly HashSet<FlowState> Flows = new();
    }

    internal sealed class SessionState
    {
        public Entry? Entry;
        public bool Closed;
        public ulong FromClient;
        public ulong ToClient;
    }

    internal sealed class FlowState
    {
        public Entry? Entry;
        public bool Closed;
        public string Kind = "";
        public string To = "";
        public DateTimeOffset Opened;
        public ulong FromClient;
        public ulong ToClient;
    }
}

/// <summary>An open session counted against one client; add its byte counts and dispose it to fold them into the client totals.</summary>
public sealed class SessionLease : IDisposable
{
    private readonly ClientAccountingRegistry registry;
    private readonly ClientAccountingRegistry.SessionState state;

    internal SessionLease(ClientAccountingRegistry registry, ClientAccountingRegistry.SessionState state)
    {
        this.registry = registry;
        this.state = state;
    }

    /// <summary>Whether the session has ended (disposed, or closed by a client reload).</summary>
    public bool IsClosed => registry.SessionClosed(state);

    /// <summary>Counts bytes received from the client on this session.</summary>
    public void AddFromClient(ulong bytes) => registry.AddSessionBytes(state, bytes, 0);

    /// <summary>Counts bytes sent to the client on this session.</summary>
    public void AddToClient(ulong bytes) => registry.AddSessionBytes(state, 0, bytes);

    /// <summary>Counts both directions at once.</summary>
    public void AddBytes(ulong bytesFromClient, ulong bytesToClient) => registry.AddSessionBytes(state, bytesFromClient, bytesToClient);

    /// <summary>Ends the session and folds its live byte counts into the client's lifetime totals; safe to call more than once.</summary>
    public void Dispose() => registry.CloseSession(state);
}

/// <summary>An open connection counted against one client; add its byte counts and dispose it when it closes.</summary>
public sealed class FlowLease : IDisposable
{
    private readonly ClientAccountingRegistry registry;
    private readonly ClientAccountingRegistry.FlowState state;

    internal FlowLease(ClientAccountingRegistry registry, ClientAccountingRegistry.FlowState state)
    {
        this.registry = registry;
        this.state = state;
    }

    /// <summary>Whether the connection has ended (disposed, cut, or closed by a client reload).</summary>
    public bool IsClosed => registry.FlowClosed(state);

    /// <summary>Counts bytes received from the client on this connection.</summary>
    public void AddFromClient(ulong bytes) => registry.AddFlowBytes(state, bytes, 0);

    /// <summary>Counts bytes sent to the client on this connection.</summary>
    public void AddToClient(ulong bytes) => registry.AddFlowBytes(state, 0, bytes);

    /// <summary>Counts both directions at once.</summary>
    public void AddBytes(ulong bytesFromClient, ulong bytesToClient) => registry.AddFlowBytes(state, bytesFromClient, bytesToClient);

    /// <summary>Ends the connection; safe to call more than once.</summary>
    public void Dispose() => registry.CloseFlow(state);
}
