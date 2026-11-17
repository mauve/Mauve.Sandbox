namespace Mauve.Sandbox;

/// <summary>Concurrent, bounded capture of sandbox output streams.</summary>
public static partial class SandboxOutputCapture
{
    /// <summary>
    /// Drains two caller-owned streams concurrently, retaining at most <paramref name="maximumBytes"/>
    /// combined. Both streams' asynchronous reads must return promptly and support cancellation
    /// of pending reads. Use <see cref="CapturePipesAsync"/> for sandbox pipe handles.
    /// </summary>
    public static async Task<SandboxCapturedOutput> CaptureAsync(
        Stream standardOutput,
        Stream standardError,
        int maximumBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(standardOutput);
        ArgumentNullException.ThrowIfNull(standardError);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumBytes);
        if (!standardOutput.CanRead || !standardError.CanRead || ReferenceEquals(standardOutput, standardError))
        {
            throw new ArgumentException("Capture requires two distinct readable streams.");
        }

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        using var output = new MemoryStream();
        using var error = new MemoryStream();
        var state = new CaptureState(maximumBytes);
        await Task.WhenAll(
            DrainAsync(standardOutput, output, state, stop),
            DrainAsync(standardError, error, state, stop)).ConfigureAwait(false);
        return new SandboxCapturedOutput(output.ToArray(), error.ToArray(), state.Truncated);
    }

    private static async Task DrainAsync(
        Stream source,
        MemoryStream destination,
        CaptureState state,
        CancellationTokenSource stop)
    {
        var buffer = new byte[8192];
        try
        {
            while (true)
            {
                var count = await source.ReadAsync(buffer, stop.Token).ConfigureAwait(false);
                if (count == 0)
                {
                    return;
                }

                state.Write(destination, buffer.AsSpan(0, count));
            }
        }
        catch (Exception readFailure)
        {
            try
            {
                await stop.CancelAsync().ConfigureAwait(false);
            }
            catch (Exception cancellationFailure)
            {
                throw new AggregateException(readFailure, cancellationFailure);
            }

            throw;
        }
    }

    private sealed class CaptureState(int maximumBytes)
    {
        private readonly Lock _gate = new();
        private int _remaining = maximumBytes;

        public bool Truncated { get; private set; }

        public void Write(MemoryStream destination, ReadOnlySpan<byte> bytes)
        {
            lock (_gate)
            {
                var count = Math.Min(bytes.Length, _remaining);
                destination.Write(bytes[..count]);
                _remaining -= count;
                Truncated |= count != bytes.Length;
            }
        }
    }
}
