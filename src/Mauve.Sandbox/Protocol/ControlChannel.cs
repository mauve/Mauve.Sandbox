using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using Mauve.Sandbox.Interop;
using Microsoft.Win32.SafeHandles;

namespace Mauve.Sandbox.Protocol;

/// <summary>One launcher-to-caller message, with at most one received descriptor.</summary>
internal readonly record struct LauncherEvent(MessageType Type, byte[] Payload, SafeFileHandle? Descriptor);

/// <summary>
/// The caller end of the launcher's SOCK_SEQPACKET control socket. A dedicated thread blocks in
/// <c>recvmsg</c> and publishes events; disposal shuts the socket down, which a supervised launcher
/// treats as a request to kill the workload.
/// </summary>
internal sealed unsafe class ControlChannel : IDisposable
{
    private const int ReceiveBufferBytes = 1024;
    private const int ControlBufferBytes = 64;
    private const int ControlHeaderBytes = 16;
    private readonly Channel<LauncherEvent> _events = Channel.CreateUnbounded<LauncherEvent>(
        new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });

    private readonly SafeFileHandle _socket;
    private Thread? _reader;
    private int _disposed;

    private ControlChannel(SafeFileHandle socket)
    {
        _socket = socket;
    }

    public ChannelReader<LauncherEvent> Events => _events.Reader;

    /// <summary>Creates a close-on-exec socket pair; the child end is returned for the launcher.</summary>
    public static ControlChannel Create(out SafeFileHandle childEnd)
    {
        var descriptors = stackalloc int[2];
        if (LibC.SocketPair(LibC.AfUnix, LibC.SockSeqPacket | LibC.SockCloexec, 0, descriptors) != 0)
        {
            throw ProcessDescriptor.LastError("socketpair");
        }

        childEnd = new SafeFileHandle(descriptors[1], ownsHandle: true);
        return new ControlChannel(new SafeFileHandle(descriptors[0], ownsHandle: true));
    }

    public void StartReading()
    {
        _reader = new Thread(ReadLoop) { IsBackground = true, Name = "Mauve.Sandbox control" };
        _reader.Start();
    }

    /// <summary>Sends one message, optionally with descriptors as SCM_RIGHTS.</summary>
    public void Send(MessageType type, ReadOnlySpan<byte> payload, IReadOnlyList<SafeHandle>? descriptors = null)
    {
        var count = descriptors?.Count ?? 0;
        if (count > LauncherProtocol.MaximumPassedDescriptors)
        {
            throw new ArgumentOutOfRangeException(nameof(descriptors));
        }

        var message = new byte[LauncherProtocol.HeaderSize + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(message, LauncherProtocol.Magic);
        BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(4), LauncherProtocol.Version);
        BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(6), (ushort)type);
        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(8), (uint)payload.Length);
        payload.CopyTo(message.AsSpan(LauncherProtocol.HeaderSize));

        var controlLength = count == 0 ? 0 : Align(ControlHeaderBytes + (count * sizeof(int)));
        var control = new byte[Math.Max(controlLength, 1)];
        var references = new bool[count];
        var socketReference = false;
        try
        {
            _socket.DangerousAddRef(ref socketReference);
            fixed (byte* controlPointer = control)
            {
                if (count != 0)
                {
                    var header = (LibC.ControlMessageHeader*)controlPointer;
                    header->Length = (nuint)(ControlHeaderBytes + (count * sizeof(int)));
                    header->Level = LibC.SolSocket;
                    header->Type = LibC.ScmRights;
                    var data = (int*)(controlPointer + ControlHeaderBytes);
                    for (var index = 0; index < count; index++)
                    {
                        descriptors![index].DangerousAddRef(ref references[index]);
                        data[index] = checked((int)descriptors[index].DangerousGetHandle());
                    }
                }

                fixed (byte* messagePointer = message)
                {
                    var vector = new LibC.IoVector { Base = messagePointer, Length = (nuint)message.Length };
                    var header = new LibC.MessageHeader
                    {
                        Vectors = &vector,
                        VectorCount = 1,
                        Control = count == 0 ? null : controlPointer,
                        ControlLength = (nuint)controlLength,
                    };
                    nint sent;
                    do
                    {
                        sent = LibC.SendMessage((int)_socket.DangerousGetHandle(), &header, LibC.MsgNoSignal);
                    }
                    while (sent < 0 && Marshal.GetLastPInvokeError() == LibC.Eintr);

                    if (sent != message.Length)
                    {
                        var error = sent < 0 ? Marshal.GetLastPInvokeError() : 0;
                        throw new SandboxException(
                            SandboxErrorCodes.ProtocolViolation,
                            SandboxFailureCategory.Protocol,
                            SandboxStage.Protocol,
                            error,
                            "sending a control message to the launcher failed");
                    }
                }
            }
        }
        finally
        {
            for (var index = 0; index < count; index++)
            {
                if (references[index])
                {
                    descriptors![index].DangerousRelease();
                }
            }

            if (socketReference)
            {
                _socket.DangerousRelease();
            }
        }
    }

    /// <summary>Shuts both directions down; the reader observes end of stream.</summary>
    public void Shutdown()
    {
        var added = false;
        try
        {
            _socket.DangerousAddRef(ref added);
            _ = LibC.Shutdown((int)_socket.DangerousGetHandle(), LibC.ShutdownReadWrite);
        }
        catch (ObjectDisposedException)
        {
        }
        finally
        {
            if (added)
            {
                _socket.DangerousRelease();
            }
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        Shutdown();
        _reader?.Join();
        _socket.Dispose();
        while (_events.Reader.TryRead(out var item))
        {
            item.Descriptor?.Dispose();
        }
    }

    internal static LauncherEvent Parse(ReadOnlySpan<byte> message, SafeFileHandle? descriptor)
    {
        if (message.Length < LauncherProtocol.HeaderSize ||
            BinaryPrimitives.ReadUInt32LittleEndian(message) != LauncherProtocol.Magic ||
            BinaryPrimitives.ReadUInt16LittleEndian(message[4..]) != LauncherProtocol.Version ||
            BinaryPrimitives.ReadUInt32LittleEndian(message[8..]) != (uint)(message.Length - LauncherProtocol.HeaderSize))
        {
            descriptor?.Dispose();
            throw Violation("the launcher sent a malformed control message");
        }

        var type = (MessageType)BinaryPrimitives.ReadUInt16LittleEndian(message[6..]);
        var expectsDescriptor = type is MessageType.Ready or MessageType.SeccompNotifyDescriptor;
        if (expectsDescriptor != (descriptor is not null))
        {
            descriptor?.Dispose();
            throw Violation("the launcher sent an unexpected descriptor set");
        }

        return new LauncherEvent(type, message[LauncherProtocol.HeaderSize..].ToArray(), descriptor);
    }

    private static SandboxException Violation(string detail, int errorNumber = 0) =>
        new(SandboxErrorCodes.ProtocolViolation, SandboxFailureCategory.Protocol, SandboxStage.Protocol, errorNumber, detail);

    private static int Align(int length) => (length + 7) & ~7;

    private void ReadLoop()
    {
        var buffer = new byte[ReceiveBufferBytes];
        var control = new byte[ControlBufferBytes];
        try
        {
            while (true)
            {
                var received = Receive(buffer, control, out var descriptor);
                if (received == 0)
                {
                    break;
                }

                _ = _events.Writer.TryWrite(Parse(buffer.AsSpan(0, received), descriptor));
            }

            _ = _events.Writer.TryComplete();
        }
        catch (Exception exception) when (exception is SandboxException or ObjectDisposedException)
        {
            _ = _events.Writer.TryComplete(exception);
        }
    }

    private int Receive(byte[] buffer, byte[] control, out SafeFileHandle? descriptor)
    {
        descriptor = null;
        var added = false;
        try
        {
            _socket.DangerousAddRef(ref added);
            fixed (byte* bufferPointer = buffer)
            fixed (byte* controlPointer = control)
            {
                var vector = new LibC.IoVector { Base = bufferPointer, Length = (nuint)buffer.Length };
                var header = new LibC.MessageHeader
                {
                    Vectors = &vector,
                    VectorCount = 1,
                    Control = controlPointer,
                    ControlLength = (nuint)control.Length,
                };
                nint received;
                do
                {
                    received = LibC.ReceiveMessage((int)_socket.DangerousGetHandle(), &header, LibC.MsgCmsgCloexec);
                }
                while (received < 0 && Marshal.GetLastPInvokeError() == LibC.Eintr);

                if (received < 0)
                {
                    throw Violation("receiving a control message failed", Marshal.GetLastPInvokeError());
                }

                var descriptors = CollectDescriptors(controlPointer, header.ControlLength);
                if ((header.Flags & (LibC.MsgTruncated | LibC.MsgControlTruncated)) != 0 || descriptors.Count > 1)
                {
                    foreach (var extra in descriptors)
                    {
                        extra.Dispose();
                    }

                    throw Violation("the launcher sent an oversized control message");
                }

                descriptor = descriptors.Count == 1 ? descriptors[0] : null;
                if (received == 0 && descriptor is not null)
                {
                    descriptor.Dispose();
                    throw Violation("the launcher sent a descriptor without a message");
                }

                return (int)received;
            }
        }
        finally
        {
            if (added)
            {
                _socket.DangerousRelease();
            }
        }
    }

    private static List<SafeFileHandle> CollectDescriptors(byte* control, nuint length)
    {
        var result = new List<SafeFileHandle>();
        var offset = 0;
        while (offset + ControlHeaderBytes <= (int)length)
        {
            var header = (LibC.ControlMessageHeader*)(control + offset);
            var messageLength = (int)header->Length;
            if (messageLength < ControlHeaderBytes || offset + messageLength > (int)length)
            {
                break;
            }

            if (header->Level == LibC.SolSocket && header->Type == LibC.ScmRights)
            {
                var data = (int*)(control + offset + ControlHeaderBytes);
                var count = (messageLength - ControlHeaderBytes) / sizeof(int);
                for (var index = 0; index < count; index++)
                {
                    result.Add(new SafeFileHandle(data[index], ownsHandle: true));
                }
            }

            offset += Align(messageLength);
        }

        return result;
    }
}
