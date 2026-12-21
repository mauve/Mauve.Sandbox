using System.IO.Pipes;
using System.Runtime.InteropServices;
using Mauve.Sandbox.Interop;
using Microsoft.Win32.SafeHandles;

namespace Mauve.Sandbox.Tests;

[TestClass]
public sealed class SandboxOutputCaptureTests
{
    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-019 Bounded concurrent output capture")]
    public async Task Capture_keeps_both_streams_within_one_limit_and_drains_excess()
    {
        var standardOutput = Enumerable.Range(0, 40_000).Select(static value => (byte)(value % 251)).ToArray();
        var standardError = Enumerable.Range(0, 40_000).Select(static value => (byte)(value % 241)).ToArray();
        using var output = new MemoryStream(standardOutput);
        using var error = new MemoryStream(standardError);

        var result = await SandboxOutputCapture.CaptureAsync(output, error, 12_345, TestContext.CancellationToken).ConfigureAwait(false);

        Assert.IsTrue(result.Truncated);
        Assert.AreEqual(12_345, result.StandardOutput.Length + result.StandardError.Length);
        Assert.AreSequenceEqual(standardOutput.AsSpan(0, result.StandardOutput.Length).ToArray(), result.StandardOutput.ToArray());
        Assert.AreSequenceEqual(standardError.AsSpan(0, result.StandardError.Length).ToArray(), result.StandardError.ToArray());
        Assert.AreEqual(output.Length, output.Position);
        Assert.AreEqual(error.Length, error.Position);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-019 Bounded concurrent output capture")]
    public async Task Capture_returns_complete_separate_streams_without_truncation()
    {
        using var output = new MemoryStream("out"u8.ToArray());
        using var error = new MemoryStream("err"u8.ToArray());

        var result = await SandboxOutputCapture.CaptureAsync(output, error, 6, TestContext.CancellationToken).ConfigureAwait(false);

        Assert.IsFalse(result.Truncated);
        Assert.AreSequenceEqual("out"u8.ToArray(), result.StandardOutput.ToArray());
        Assert.AreSequenceEqual("err"u8.ToArray(), result.StandardError.ToArray());
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-019 Bounded concurrent output capture")]
    public async Task Capture_reads_both_streams_concurrently()
    {
        var barrier = new ReadBarrier();
        using var output = new CoordinatedStream("out"u8.ToArray(), barrier);
        using var error = new CoordinatedStream("err"u8.ToArray(), barrier);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        var result = await SandboxOutputCapture.CaptureAsync(output, error, 6, timeout.Token).ConfigureAwait(false);

        Assert.IsFalse(result.Truncated);
        Assert.AreSequenceEqual("out"u8.ToArray(), result.StandardOutput.ToArray());
        Assert.AreSequenceEqual("err"u8.ToArray(), result.StandardError.ToArray());
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-019 Bounded concurrent output capture")]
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
        _ = await Assert.ThrowsAsync<OperationCanceledException>(() =>
            SandboxOutputCapture.CaptureAsync(output, error, 1024, cancellation.Token)).ConfigureAwait(false);
        Assert.IsTrue(output.CancellationObserved);
        Assert.IsTrue(error.CancellationObserved);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-019 Bounded concurrent output capture")]
    public async Task Capture_rejects_an_invalid_limit_or_shared_stream()
    {
        using var output = new MemoryStream();
        using var error = new MemoryStream();

        _ = await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(() =>
            SandboxOutputCapture.CaptureAsync(output, error, 0, TestContext.CancellationToken)).ConfigureAwait(false);
        _ = await Assert.ThrowsAsync<ArgumentException>(() =>
            SandboxOutputCapture.CaptureAsync(output, output, 1024, TestContext.CancellationToken)).ConfigureAwait(false);
        Assert.AreEqual(0, output.Position);
        Assert.AreEqual(0, error.Position);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-019 Bounded concurrent output capture")]
    public async Task Capture_propagates_read_failure_and_cancels_the_other_reader()
    {
        using var output = new FailingStream();
        using var error = new CancellationStream();

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        _ = await Assert.ThrowsExactlyAsync<IOException>(() =>
            SandboxOutputCapture.CaptureAsync(output, error, 1024, timeout.Token)).ConfigureAwait(false);

        Assert.IsTrue(error.CancellationObserved);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-019 Bounded concurrent output capture")]
    public async Task Capture_preserves_read_failure_when_a_cancellation_callback_fails()
    {
        using var output = new FailingCancellationStream();
        using var error = new CancellationStream();

        var failure = await Assert.ThrowsExactlyAsync<AggregateException>(() =>
            SandboxOutputCapture.CaptureAsync(output, error, 1024, TestContext.CancellationToken)).ConfigureAwait(false);

        Assert.Contains(exception => exception is IOException, failure.Flatten().InnerExceptions);
        Assert.Contains(exception => exception is InvalidOperationException, failure.Flatten().InnerExceptions);
    }

    [TestMethod(Requires = SandboxTestLane.Rootless)]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-019 Bounded concurrent output capture")]
    public async Task Pipe_capture_rejects_non_pipes_and_closes_transferred_handles()
    {
        using var output = File.OpenHandle("/dev/null", FileMode.Open, FileAccess.Read);
        using var error = File.OpenHandle("/dev/null", FileMode.Open, FileAccess.Read);

        _ = await Assert.ThrowsExactlyAsync<System.ComponentModel.Win32Exception>(() =>
            SandboxOutputCapture.CapturePipesAsync(output, error, 1024, TestContext.CancellationToken)).ConfigureAwait(false);

        Assert.IsTrue(output.IsClosed);
        Assert.IsTrue(error.IsClosed);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-021 Streaming pipe output")]
    public async Task Pipe_streaming_delivers_both_streams_and_completes_each_once()
    {
        using var output = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var error = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var outputHandle = DuplicateReadHandle(output);
        using var errorHandle = DuplicateReadHandle(error);
        using var sink = new RecordingSink();
#pragma warning disable CA2025 // Capture owns the handles and is awaited in the finally block.
        var capture = SandboxOutputCapture.StreamPipesAsync(Pipes(outputHandle, errorHandle), sink, TestContext.CancellationToken);
#pragma warning restore CA2025
        var expectedOutput = Enumerable.Range(0, 100_000).Select(static value => (byte)(value % 251)).ToArray();
        var expectedError = Enumerable.Range(0, 100_000).Select(static value => (byte)(value % 241)).ToArray();

        try
        {
            await Task.WhenAll(output.WriteAsync(expectedOutput, TestContext.CancellationToken).AsTask(),
                error.WriteAsync(expectedError, TestContext.CancellationToken).AsTask()).ConfigureAwait(false);
        }
        finally
        {
            output.SafePipeHandle.Dispose();
            error.SafePipeHandle.Dispose();
            await capture.ConfigureAwait(false);
        }

        Assert.AreSequenceEqual(expectedOutput, sink.Bytes(7));
        Assert.AreSequenceEqual(expectedError, sink.Bytes(1023));
        Assert.AreEqual(1, sink.Completions(7));
        Assert.AreEqual(1, sink.Completions(1023));
        Assert.AreEqual(2, sink.DescriptorCount);
        Assert.IsTrue(outputHandle.IsClosed);
        Assert.IsTrue(errorHandle.IsClosed);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-021 Streaming pipe output")]
    public async Task Pipe_streaming_propagates_sink_failure_and_closes_all_handles()
    {
        using var output = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var error = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var extra = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var outputHandle = DuplicateReadHandle(output);
        using var errorHandle = DuplicateReadHandle(error);
        using var extraHandle = DuplicateReadHandle(extra);
#pragma warning disable CA2025 // Capture owns the handles and is awaited in the finally block.
        var capture = SandboxOutputCapture.StreamPipesAsync(
            new Dictionary<int, SafeFileHandle> { [7] = outputHandle, [42] = extraHandle, [1023] = errorHandle }, new FailingSink(),
            TestContext.CancellationToken);
#pragma warning restore CA2025

        IOException? observed = null;
        try
        {
            try
            {
                await output.WriteAsync("data"u8.ToArray(), TestContext.CancellationToken).ConfigureAwait(false);
            }
            finally
            {
                output.SafePipeHandle.Dispose();
                error.SafePipeHandle.Dispose();
                extra.SafePipeHandle.Dispose();
                await capture.ConfigureAwait(false);
            }

            Assert.Fail("Sink failure was not propagated.");
        }
        catch (IOException exception)
        {
            observed = exception;
        }

        Assert.IsNotNull(observed);
        Assert.AreEqual("Sink failed.", observed.Message);
        Assert.IsTrue(outputHandle.IsClosed);
        Assert.IsTrue(errorHandle.IsClosed);
        Assert.IsTrue(extraHandle.IsClosed);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-021 Streaming pipe output")]
    public async Task Pipe_streaming_cancellation_closes_all_handles()
    {
        using var output = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var error = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var extra = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var outputHandle = DuplicateReadHandle(output);
        using var errorHandle = DuplicateReadHandle(error);
        using var extraHandle = DuplicateReadHandle(extra);
        using var cancellation = new CancellationTokenSource();
        using var sink = new RecordingSink();
#pragma warning disable CA2025 // Capture owns the handles and is awaited in the finally block.
        var capture = SandboxOutputCapture.StreamPipesAsync(
            new Dictionary<int, SafeFileHandle> { [7] = outputHandle, [42] = extraHandle, [1023] = errorHandle }, sink, cancellation.Token);
#pragma warning restore CA2025
        try
        {
            try
            {
                await cancellation.CancelAsync().ConfigureAwait(false);
            }
            finally
            {
                await capture.ConfigureAwait(false);
            }

            Assert.Fail("Cancellation was not propagated.");
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
        }
        Assert.IsTrue(outputHandle.IsClosed);
        Assert.IsTrue(errorHandle.IsClosed);
        Assert.IsTrue(extraHandle.IsClosed);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-021 Streaming pipe output")]
    public async Task Pipe_streaming_cancels_a_pending_sink_and_closes_both_handles()
    {
        using var output = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var error = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var outputHandle = DuplicateReadHandle(output);
        using var errorHandle = DuplicateReadHandle(error);
        using var cancellation = new CancellationTokenSource();
        var sink = new BlockingSink();
#pragma warning disable CA2025 // Capture owns the handles and is awaited in the finally block.
        var capture = SandboxOutputCapture.StreamPipesAsync(Pipes(outputHandle, errorHandle), sink, cancellation.Token);
#pragma warning restore CA2025
        var cancelled = false;
        try
        {
            try
            {
                await output.WriteAsync("data"u8.ToArray(), TestContext.CancellationToken).ConfigureAwait(false);
                await sink.Started.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.CancellationToken).ConfigureAwait(false);
            }
            finally
            {
                await cancellation.CancelAsync().ConfigureAwait(false);
                await capture.ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            cancelled = true;
        }

        Assert.IsTrue(cancelled);
        Assert.IsTrue(outputHandle.IsClosed);
        Assert.IsTrue(errorHandle.IsClosed);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-021 Streaming pipe output")]
    public async Task Pipe_streaming_snapshots_a_single_nonstandard_descriptor()
    {
        using var pipe = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var handle = DuplicateReadHandle(pipe);
        using var sink = new RecordingSink();
        var selection = new Dictionary<int, SafeFileHandle> { [42] = handle };
#pragma warning disable CA2025 // Capture owns the handle and is awaited in the finally block.
        var capture = SandboxOutputCapture.StreamPipesAsync(selection, sink, TestContext.CancellationToken);
#pragma warning restore CA2025
        selection.Clear();
        try
        {
            await pipe.WriteAsync("single"u8.ToArray(), TestContext.CancellationToken).ConfigureAwait(false);
        }
        finally
        {
            pipe.SafePipeHandle.Dispose();
            await capture.ConfigureAwait(false);
        }

        Assert.AreSequenceEqual("single"u8.ToArray(), sink.Bytes(42));
        Assert.AreEqual(1, sink.Completions(42));
        Assert.AreEqual(1, sink.DescriptorCount);
        Assert.IsTrue(handle.IsClosed);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-021 Streaming pipe output")]
    public async Task Pipe_streaming_drains_multiple_arbitrary_descriptors_in_order()
    {
        using var first = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var second = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var third = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var firstHandle = DuplicateReadHandle(first);
        using var secondHandle = DuplicateReadHandle(second);
        using var thirdHandle = DuplicateReadHandle(third);
        using var sink = new RecordingSink();
        var selection = new Dictionary<int, SafeFileHandle> { [0] = firstHandle, [11] = secondHandle, [1023] = thirdHandle };
        var content = Enumerable.Range(0, 100_000).Select(static value => (byte)(value % 251)).ToArray();
#pragma warning disable CA2025 // Capture owns the handles and is awaited in the finally block.
        var capture = SandboxOutputCapture.StreamPipesAsync(selection, sink, TestContext.CancellationToken);
#pragma warning restore CA2025
        try
        {
            await Task.WhenAll(first.WriteAsync(content, TestContext.CancellationToken).AsTask(),
                second.WriteAsync(content.AsMemory(0, 20_000), TestContext.CancellationToken).AsTask(),
                third.WriteAsync(content.AsMemory(0, 30_000), TestContext.CancellationToken).AsTask()).ConfigureAwait(false);
        }
        finally
        {
            first.SafePipeHandle.Dispose();
            second.SafePipeHandle.Dispose();
            third.SafePipeHandle.Dispose();
            await capture.ConfigureAwait(false);
        }

        Assert.AreSequenceEqual(content, sink.Bytes(0));
        Assert.AreSequenceEqual(content.AsSpan(0, 20_000).ToArray(), sink.Bytes(11));
        Assert.AreSequenceEqual(content.AsSpan(0, 30_000).ToArray(), sink.Bytes(1023));
        Assert.AreEqual(1, sink.Completions(0));
        Assert.AreEqual(1, sink.Completions(11));
        Assert.AreEqual(1, sink.Completions(1023));
        Assert.AreEqual(3, sink.DescriptorCount);
        Assert.IsTrue(firstHandle.IsClosed);
        Assert.IsTrue(secondHandle.IsClosed);
        Assert.IsTrue(thirdHandle.IsClosed);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-021 Streaming pipe output")]
    public void Pipe_streaming_rejects_invalid_selections_without_taking_ownership()
    {
        using var pipe = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var handle = DuplicateReadHandle(pipe);
        using var alias = new SafeFileHandle(handle.DangerousGetHandle(), ownsHandle: false);
        using var closed = DuplicateReadHandle(pipe);
        closed.Dispose();
        using var sink = new RecordingSink();

        _ = Assert.ThrowsExactly<ArgumentException>(() => SandboxOutputCapture.StreamPipesAsync(
            new Dictionary<int, SafeFileHandle>(), sink, TestContext.CancellationToken));
        _ = Assert.ThrowsExactly<ArgumentException>(() => SandboxOutputCapture.StreamPipesAsync(
            new Dictionary<int, SafeFileHandle> { [-1] = handle }, sink, TestContext.CancellationToken));
        _ = Assert.ThrowsExactly<ArgumentException>(() => SandboxOutputCapture.StreamPipesAsync(
            new Dictionary<int, SafeFileHandle> { [1024] = handle }, sink, TestContext.CancellationToken));
        _ = Assert.ThrowsExactly<ArgumentException>(() => SandboxOutputCapture.StreamPipesAsync(
            new Dictionary<int, SafeFileHandle> { [1] = handle, [7] = alias }, sink, TestContext.CancellationToken));
        _ = Assert.ThrowsExactly<ArgumentException>(() => SandboxOutputCapture.StreamPipesAsync(
            new Dictionary<int, SafeFileHandle> { [1] = handle, [7] = closed }, sink, TestContext.CancellationToken));
        _ = Assert.ThrowsExactly<ArgumentException>(() => SandboxOutputCapture.StreamPipesAsync(
            new Dictionary<int, SafeFileHandle> { [1] = handle, [7] = null! }, sink, TestContext.CancellationToken));
        Assert.IsFalse(handle.IsClosed);
        Assert.IsFalse(alias.IsClosed);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-021 Streaming pipe output")]
    public void Pipe_streaming_rejects_too_many_pipes_without_taking_ownership()
    {
        using var pipe = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var sink = new RecordingSink();
        var selection = new Dictionary<int, SafeFileHandle>();
        try
        {
            for (var target = 0; target < 65; target++)
            {
                selection.Add(target, DuplicateReadHandle(pipe));
            }

            _ = Assert.ThrowsExactly<ArgumentException>(() => SandboxOutputCapture.StreamPipesAsync(selection, sink, TestContext.CancellationToken));
            Assert.IsTrue(selection.Values.All(static handle => !handle.IsClosed));
        }
        finally
        {
            foreach (var handle in selection.Values)
            {
                handle.Dispose();
            }
        }
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-021 Streaming pipe output")]
    public async Task Pipe_streaming_rejects_a_write_handle_and_closes_all_selected_handles()
    {
        using var first = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var second = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var read = DuplicateReadHandle(first);
        var descriptor = LibC.Fcntl((int)second.SafePipeHandle.DangerousGetHandle(), LibC.FDuplicateCloexec, 0);
        Assert.IsGreaterThanOrEqualTo(0, descriptor);
        using var write = new SafeFileHandle(descriptor, ownsHandle: true);
        using var sink = new RecordingSink();

        _ = await Assert.ThrowsExactlyAsync<ArgumentException>(() => SandboxOutputCapture.StreamPipesAsync(
            new Dictionary<int, SafeFileHandle> { [7] = read, [9] = write }, sink, TestContext.CancellationToken)).ConfigureAwait(false);

        Assert.IsTrue(read.IsClosed);
        Assert.IsTrue(write.IsClosed);
        Assert.AreEqual(0, sink.DescriptorCount);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-021 Streaming pipe output")]
    public async Task Pipe_streaming_propagates_completion_failure_and_closes_all_selected_handles()
    {
        using var first = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var second = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        using var firstHandle = DuplicateReadHandle(first);
        using var secondHandle = DuplicateReadHandle(second);
        first.SafePipeHandle.Dispose();

        var failure = await Assert.ThrowsExactlyAsync<IOException>(() => SandboxOutputCapture.StreamPipesAsync(
            new Dictionary<int, SafeFileHandle> { [7] = firstHandle, [42] = secondHandle },
            new FailingCompletionSink(), TestContext.CancellationToken)).ConfigureAwait(false);

        Assert.AreEqual("Completion failed.", failure.Message);
        Assert.IsTrue(firstHandle.IsClosed);
        Assert.IsTrue(secondHandle.IsClosed);
    }

    private static Dictionary<int, SafeFileHandle> Pipes(SafeFileHandle output, SafeFileHandle error) =>
        new() { [7] = output, [1023] = error };

    private static SafeFileHandle DuplicateReadHandle(AnonymousPipeServerStream pipe)
    {
        var descriptor = LibC.Fcntl((int)pipe.ClientSafePipeHandle.DangerousGetHandle(), LibC.FDuplicateCloexec, 0);
        return descriptor < 0
            ? throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError())
            : new SafeFileHandle(descriptor, ownsHandle: true);
    }

    private sealed class RecordingSink : ISandboxOutputSink, IDisposable
    {
        private readonly Dictionary<int, MemoryStream> _streams = [];
        private readonly Dictionary<int, int> _completions = [];
        public int DescriptorCount => _streams.Count;
        public byte[] Bytes(int descriptor) => _streams[descriptor].ToArray();
        public int Completions(int descriptor) => _completions.GetValueOrDefault(descriptor);

        public ValueTask WriteAsync(int descriptor, ReadOnlyMemory<byte> chunk, CancellationToken cancellationToken)
        {
            Assert.AreEqual(0, Completions(descriptor));
            Stream(descriptor).Write(chunk.Span);
            return ValueTask.CompletedTask;
        }

        public ValueTask CompleteAsync(int descriptor, CancellationToken cancellationToken)
        {
            _ = Stream(descriptor);
            _completions[descriptor] = Completions(descriptor) + 1;
            return ValueTask.CompletedTask;
        }

        public void Dispose()
        {
            foreach (var stream in _streams.Values)
            {
                stream.Dispose();
            }
        }

        private MemoryStream Stream(int descriptor)
        {
            if (!_streams.TryGetValue(descriptor, out var stream))
            {
                stream = new MemoryStream();
                _streams.Add(descriptor, stream);
            }
            return stream;
        }
    }

    private sealed class FailingSink : ISandboxOutputSink
    {
        public ValueTask WriteAsync(int descriptor, ReadOnlyMemory<byte> chunk, CancellationToken cancellationToken) =>
            ValueTask.FromException(new IOException("Sink failed."));

        public ValueTask CompleteAsync(int descriptor, CancellationToken cancellationToken) =>
            ValueTask.CompletedTask;
    }

    private sealed class FailingCompletionSink : ISandboxOutputSink
    {
        public ValueTask WriteAsync(int descriptor, ReadOnlyMemory<byte> chunk, CancellationToken cancellationToken) =>
            ValueTask.CompletedTask;

        public ValueTask CompleteAsync(int descriptor, CancellationToken cancellationToken) =>
            ValueTask.FromException(new IOException("Completion failed."));
    }

    private sealed class BlockingSink : ISandboxOutputSink
    {
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async ValueTask WriteAsync(
            int descriptor, ReadOnlyMemory<byte> chunk, CancellationToken cancellationToken)
        {
            Started.SetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        }

        public ValueTask CompleteAsync(int descriptor, CancellationToken cancellationToken) =>
            ValueTask.CompletedTask;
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

    public TestContext TestContext { get; set; } = null!;
}
