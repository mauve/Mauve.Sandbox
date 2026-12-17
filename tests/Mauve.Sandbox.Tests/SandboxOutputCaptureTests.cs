namespace Mauve.Sandbox.Tests;

public sealed class SandboxOutputCaptureTests
{
    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-019")]
    public async Task Capture_keeps_both_streams_within_one_limit_and_drains_excess()
    {
        var standardOutput = Enumerable.Range(0, 40_000).Select(static value => (byte)(value % 251)).ToArray();
        var standardError = Enumerable.Range(0, 40_000).Select(static value => (byte)(value % 241)).ToArray();
        using var output = new MemoryStream(standardOutput);
        using var error = new MemoryStream(standardError);

        var result = await SandboxOutputCapture.CaptureAsync(output, error, 12_345).ConfigureAwait(false);

        Assert.True(result.Truncated);
        Assert.Equal(12_345, result.StandardOutput.Length + result.StandardError.Length);
        Assert.Equal(standardOutput.AsSpan(0, result.StandardOutput.Length).ToArray(), result.StandardOutput.ToArray());
        Assert.Equal(standardError.AsSpan(0, result.StandardError.Length).ToArray(), result.StandardError.ToArray());
        Assert.Equal(output.Length, output.Position);
        Assert.Equal(error.Length, error.Position);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-019")]
    public async Task Capture_returns_complete_separate_streams_without_truncation()
    {
        using var output = new MemoryStream("out"u8.ToArray());
        using var error = new MemoryStream("err"u8.ToArray());

        var result = await SandboxOutputCapture.CaptureAsync(output, error, 6).ConfigureAwait(false);

        Assert.False(result.Truncated);
        Assert.Equal("out"u8.ToArray(), result.StandardOutput.ToArray());
        Assert.Equal("err"u8.ToArray(), result.StandardError.ToArray());
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-019")]
    public async Task Capture_reads_both_streams_concurrently()
    {
        var barrier = new ReadBarrier();
        using var output = new CoordinatedStream("out"u8.ToArray(), barrier);
        using var error = new CoordinatedStream("err"u8.ToArray(), barrier);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        var result = await SandboxOutputCapture.CaptureAsync(output, error, 6, timeout.Token).ConfigureAwait(false);

        Assert.False(result.Truncated);
        Assert.Equal("out"u8.ToArray(), result.StandardOutput.ToArray());
        Assert.Equal("err"u8.ToArray(), result.StandardError.ToArray());
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-019")]
    public async Task Capture_cancellation_stops_both_readers_without_returning_a_result()
    {
        using var cancellation = new CancellationTokenSource();
        var readers = 0;
        void CancelAfterBothStart()
        {
            if (Interlocked.Increment(ref readers) == 2)
            {
                cancellation.Cancel();
            }
        }

        using var output = new CancellationStream(CancelAfterBothStart);
        using var error = new CancellationStream(CancelAfterBothStart);
        _ = await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            SandboxOutputCapture.CaptureAsync(output, error, 1024, cancellation.Token)).ConfigureAwait(false);
        Assert.True(output.CancellationObserved);
        Assert.True(error.CancellationObserved);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-019")]
    public async Task Capture_rejects_an_invalid_limit_or_shared_stream()
    {
        using var output = new MemoryStream();
        using var error = new MemoryStream();

        _ = await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            SandboxOutputCapture.CaptureAsync(output, error, 0)).ConfigureAwait(false);
        _ = await Assert.ThrowsAsync<ArgumentException>(() =>
            SandboxOutputCapture.CaptureAsync(output, output, 1024)).ConfigureAwait(false);
        Assert.Equal(0, output.Position);
        Assert.Equal(0, error.Position);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-019")]
    public async Task Capture_propagates_read_failure_and_cancels_the_other_reader()
    {
        using var output = new FailingStream();
        using var error = new CancellationStream();

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        _ = await Assert.ThrowsAsync<IOException>(() =>
            SandboxOutputCapture.CaptureAsync(output, error, 1024, timeout.Token)).ConfigureAwait(false);

        Assert.True(error.CancellationObserved);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-019")]
    public async Task Capture_preserves_read_failure_when_a_cancellation_callback_fails()
    {
        using var output = new FailingCancellationStream();
        using var error = new CancellationStream();

        var failure = await Assert.ThrowsAsync<AggregateException>(() =>
            SandboxOutputCapture.CaptureAsync(output, error, 1024)).ConfigureAwait(false);

        Assert.Contains(failure.Flatten().InnerExceptions, exception => exception is IOException);
        Assert.Contains(failure.Flatten().InnerExceptions, exception => exception is InvalidOperationException);
    }

    [Fact(Requires = SandboxTestLane.Rootless)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-019")]
    public async Task Pipe_capture_rejects_non_pipes_and_closes_transferred_handles()
    {
        using var output = File.OpenHandle("/dev/null", FileMode.Open, FileAccess.Read);
        using var error = File.OpenHandle("/dev/null", FileMode.Open, FileAccess.Read);

        _ = await Assert.ThrowsAsync<System.ComponentModel.Win32Exception>(() =>
            SandboxOutputCapture.CapturePipesAsync(output, error, 1024)).ConfigureAwait(false);

        Assert.True(output.IsClosed);
        Assert.True(error.IsClosed);
    }

    private sealed class FailingStream : MemoryStream
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<int>(new IOException("Read failed."));
    }

    private sealed class FailingCancellationStream : MemoryStream
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _ = cancellationToken.Register(static () => throw new InvalidOperationException("Cancellation failed."));
            return ValueTask.FromException<int>(new IOException("Read failed."));
        }
    }

    private sealed class CancellationStream(Action? onStart = null) : MemoryStream
    {
        public bool CancellationObserved { get; private set; }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            onStart?.Invoke();
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                CancellationObserved = true;
                throw;
            }

            return 0;
        }
    }

    private sealed class ReadBarrier
    {
        private readonly TaskCompletionSource _ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _readers;

        public async Task WaitAsync(CancellationToken cancellationToken)
        {
            if (Interlocked.Increment(ref _readers) == 2)
            {
                _ready.SetResult();
            }

            await _ready.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private sealed class CoordinatedStream(byte[] content, ReadBarrier barrier) : MemoryStream(content)
    {
        private bool _started;

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!_started)
            {
                _started = true;
                await barrier.WaitAsync(cancellationToken).ConfigureAwait(false);
            }

            return await base.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
    }
}
