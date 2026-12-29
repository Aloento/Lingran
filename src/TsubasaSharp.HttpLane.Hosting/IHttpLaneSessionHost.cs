namespace TsubasaSharp.HttpLane.Hosting;

/// <summary>
/// The lifecycle and admission surface shared by the ordinary single-lane host and the experimental
/// grouped host. ServerHost composes against this interface without exposing either host's internals.
/// </summary>
public interface IHttpLaneSessionHost : IAsyncDisposable
{
    /// <summary>The lane presenter to hand to a Kestrel pipeline or Cover preprocessor.</summary>
    HttpLaneServer Lane { get; }

    /// <summary>Number of admitted sessions (single-lane sessions or formed groups) still active.</summary>
    int ActiveSessions { get; }
}
