namespace Mauve.Sandbox;

/// <summary>Receives sandbox output before the capture buffer is reused.</summary>
/// <remarks>
/// Calls are serialized across streams. Implementations must not wait for
/// another stream to make progress and must honor cancellation. The supplied
/// memory is borrowed until the returned operation completes.
/// </remarks>
public interface ISandboxOutputSink
{
    /// <summary>Receives a nonempty chunk from the specified child descriptor.</summary>
    ValueTask WriteAsync(int descriptor, ReadOnlyMemory<byte> chunk, CancellationToken cancellationToken);

    /// <summary>Signals the end of the specified child descriptor.</summary>
    ValueTask CompleteAsync(int descriptor, CancellationToken cancellationToken);
}
