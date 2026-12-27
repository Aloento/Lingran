namespace TsubasaSharp.V1.H3Bridge;

/// <summary>Handles an authenticated fabric lane opened by the edge.</summary>
/// <remarks>
/// The listener invokes one handler per accepted lane after strict OPEN validation. Authentication and
/// authorization belong to the edge and the TS1 session runtime, never to this bridge. The handler must
/// not retain the <see cref="OpenedLane"/> after it returns; the listener closes the lane at that point.
/// </remarks>
public interface IFabricLaneHandler
{
    /// <summary>Runs one lane until it closes, fails, or <paramref name="cancellationToken"/> is signaled.</summary>
    /// <param name="lane">The opened lane. Datagrams are peer-authenticated by the edge before reaching the bridge.</param>
    /// <param name="cancellationToken">Signaled when the listener stops; handlers must finish promptly.</param>
    /// <returns>A task that completes when the handler has finished with the lane.</returns>
    ValueTask HandleLaneAsync(OpenedLane lane, CancellationToken cancellationToken);
}
