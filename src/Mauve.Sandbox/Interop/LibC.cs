using System.Runtime.InteropServices;

namespace Mauve.Sandbox.Interop;

/// <summary>
/// Linux libc and system-call bindings owned by Mauve.Sandbox. Constants are the
/// generic Linux values shared by x86_64 and arm64 unless a member says otherwise.
/// </summary>
internal static unsafe partial class LibC
{
    private const string Library = "libc";

    public const int Eintr = 4;
    public const int Echild = 10;
    public const int Eagain = 11;
    public const int Esrch = 3;
    public const int Eperm = 1;
    public const int Enoent = 2;
    public const int Eacces = 13;
    public const int Ebusy = 16;
    public const int Eexist = 17;

    public const int AfUnix = 1;
    public const int SockSeqPacket = 5;
    public const int SockCloexec = 0x80000;
    public const int SolSocket = 1;
    public const int ScmRights = 1;
    public const int MsgNoSignal = 0x4000;
    public const int MsgCmsgCloexec = 0x40000000;
    public const int MsgTruncated = 0x20;
    public const int MsgControlTruncated = 0x08;
    public const int ShutdownReadWrite = 2;

    public const int OReadOnly = 0;
    public const int OAccessMode = 3;
    public const int OWriteOnly = 1;
    public const int OReadWrite = 2;
    public const int OCreate = 0x40;
    public const int OExclusive = 0x80;
    public const int ONoControllingTerminal = 0x100;
    public const int OTruncate = 0x200;
    public const int OAppend = 0x400;
    public const int ONonblock = 0x800;
    public const int OCloexec = 0x80000;

    public const int FGetFileStatusFlags = 3;
    public const int FSetFileStatusFlags = 4;
    public const int FDuplicateCloexec = 1030;
    public const int FGetPipeSize = 1032;

    public const short PollIn = 0x0001;
    public const short PollError = 0x0008;
    public const short PollHangup = 0x0010;
    public const short PollInvalid = 0x0020;

    public const int IdTypePidFd = 3;
    public const int WaitNoHang = 1;
    public const int WaitExited = 4;
    public const int WaitNoReap = 0x01000000;
    public const int ChildExited = 1;
    public const int ChildKilled = 2;
    public const int ChildDumped = 3;

    public const long SysPidfdSendSignal = 424;
    public const long SysPidfdOpen = 434;

    public const long SysLandlockCreateRuleset = 444;

    /// <summary>The bpf(2) system-call number differs between x86_64 and the generic (arm64) table.</summary>
    public static long SysBpf => RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 321 : 280;

    /// <summary>O_DIRECTORY differs between x86_64 and the generic (arm64) ABI.</summary>
    public static int ODirectory => RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 0x10000 : 0x4000;

    /// <summary>O_NOFOLLOW differs between x86_64 and the generic (arm64) ABI.</summary>
    public static int ONoFollow => RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 0x20000 : 0x8000;

    [StructLayout(LayoutKind.Sequential)]
    public struct IoVector
    {
        public void* Base;
        public nuint Length;
    }

    /// <summary>
    /// struct msghdr. glibc uses size_t for the iovec and control lengths; little-endian
    /// musl uses a 32-bit field followed by zero padding, which is layout compatible.
    /// </summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct MessageHeader
    {
        public void* Name;
        public uint NameLength;
        public IoVector* Vectors;
        public nuint VectorCount;
        public void* Control;
        public nuint ControlLength;
        public int Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ControlMessageHeader
    {
        public nuint Length;
        public int Level;
        public int Type;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PollDescriptor
    {
        public int Descriptor;
        public short Events;
        public short ReturnedEvents;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SignalInformation
    {
        public int Signal;
        public int Error;
        public int Code;
        public int Padding;
        public int ProcessId;
        public int UserId;
        public int Status;
        public fixed int Remainder[25];
    }

    [LibraryImport(Library, EntryPoint = "socketpair", SetLastError = true)]
    public static partial int SocketPair(int domain, int type, int protocol, int* descriptors);

    [LibraryImport(Library, EntryPoint = "sendmsg", SetLastError = true)]
    public static partial nint SendMessage(int descriptor, MessageHeader* message, int flags);

    [LibraryImport(Library, EntryPoint = "recvmsg", SetLastError = true)]
    public static partial nint ReceiveMessage(int descriptor, MessageHeader* message, int flags);

    [LibraryImport(Library, EntryPoint = "shutdown", SetLastError = true)]
    public static partial int Shutdown(int descriptor, int how);

    [LibraryImport(Library, EntryPoint = "close", SetLastError = true)]
    public static partial int Close(int descriptor);

    [LibraryImport(Library, EntryPoint = "pipe2", SetLastError = true)]
    public static partial int Pipe2(int* descriptors, int flags);

    [LibraryImport(Library, EntryPoint = "open", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    public static partial int Open(string path, int flags, uint mode);

    [LibraryImport(Library, EntryPoint = "fcntl", SetLastError = true)]
    public static partial int Fcntl(int descriptor, int command, int argument);

    [LibraryImport(Library, EntryPoint = "read", SetLastError = true)]
    public static partial nint Read(int descriptor, byte* buffer, nuint count);

    [LibraryImport(Library, EntryPoint = "write", SetLastError = true)]
    public static partial nint Write(int descriptor, byte* buffer, nuint count);

    [LibraryImport(Library, EntryPoint = "poll", SetLastError = true)]
    public static partial int Poll(PollDescriptor* descriptors, nuint count, int timeoutMilliseconds);

    [LibraryImport(Library, EntryPoint = "waitid", SetLastError = true)]
    public static partial int WaitId(int idType, int id, SignalInformation* information, int options);

    [LibraryImport(Library, EntryPoint = "geteuid")]
    public static partial uint GetEffectiveUserId();

    [LibraryImport(Library, EntryPoint = "getegid")]
    public static partial uint GetEffectiveGroupId();

    [LibraryImport(Library, EntryPoint = "syscall", SetLastError = true)]
    public static partial long SyscallPidfdOpen(long number, int processId, uint flags);

    [LibraryImport(Library, EntryPoint = "syscall", SetLastError = true)]
    public static partial long SyscallPidfdSendSignal(long number, int descriptor, int signal, nint information, uint flags);

    [LibraryImport(Library, EntryPoint = "syscall", SetLastError = true)]
    public static partial long SyscallLandlockCreateRuleset(long number, void* attribute, nuint size, uint flags);

    [LibraryImport(Library, EntryPoint = "syscall", SetLastError = true)]
    public static partial long SyscallBpf(long number, int command, void* attribute, uint size);

    [LibraryImport(Library, EntryPoint = "mkdir", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    public static partial int MakeDirectory(string path, uint mode);

    [LibraryImport(Library, EntryPoint = "rmdir", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    public static partial int RemoveDirectory(string path);

    [LibraryImport(Library, EntryPoint = "link", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    public static partial int Link(string oldPath, string newPath);

    [LibraryImport(Library, EntryPoint = "lgetxattr", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    public static partial nint GetExtendedAttribute(string path, string name, byte* value, nuint size);

    [LibraryImport(Library, EntryPoint = "chmod", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    public static partial int ChangeMode(string path, uint mode);

    [LibraryImport(Library, EntryPoint = "posix_spawn", SetLastError = true)]
    public static partial int PosixSpawn(
        int* processId,
        byte* path,
        void* fileActions,
        void* attributes,
        byte** arguments,
        byte** environment);

    [LibraryImport(Library, EntryPoint = "posix_spawn_file_actions_init")]
    public static partial int FileActionsInit(void* fileActions);

    [LibraryImport(Library, EntryPoint = "posix_spawn_file_actions_destroy")]
    public static partial int FileActionsDestroy(void* fileActions);

    [LibraryImport(Library, EntryPoint = "posix_spawn_file_actions_adddup2")]
    public static partial int FileActionsAddDup2(void* fileActions, int descriptor, int target);

    [LibraryImport(Library, EntryPoint = "posix_spawn_file_actions_addopen")]
    public static partial int FileActionsAddOpen(void* fileActions, int target, byte* path, int flags, uint mode);
}
