namespace Mauve.Sandbox.Protocol;

/// <summary>
/// Mirror of native/mauve-sandbox-launcher/protocol.h (control protocol version 2).
/// Keep both files in sync; the values are wire contract.
/// </summary>
internal static class LauncherProtocol
{
    public const uint Magic = 0x5842534d;
    public const ushort Version = 2;
    public const int HeaderSize = 12;
    public const int RecordHeaderSize = 8;
    public const int MaximumSpecBytes = 262144;
    public const int MaximumPassedDescriptors = 64;
    public const int MaximumDetailBytes = 256;
    public const uint NoIndex = 0xffffffff;

    public const int MaximumArguments = 256;
    public const int MaximumEnvironment = 256;
    public const int MaximumString = 4096;
    public const int MaximumIdMaps = 8;
    public const int MaximumResourceLimits = 16;
    public const int MaximumMounts = 64;
    public const int MaximumFileSystemParameters = 512;
    public const int MaximumFileOperations = 65536;
    public const int MaximumDescriptors = 64;
    public const int MaximumLandlockRules = 64;
    public const int MaximumDescriptorTarget = 1023;
    public const int MaximumSeccompRules = 1024;
    public const int MaximumSeccompArguments = 6;
    public const int MaximumErrno = 4095;

    public const uint NetworkLoopbackUp = 1;
    public const uint IdentityAllowRoot = 1;
    public const uint IdentityTrustedNamespaceHost = 2;
    public const uint CapabilitiesAmbient = 1;
    public const uint ExecutablePathSearch = 1;
    public const uint RootFileSystemReadOnly = 1;
    public const uint RootFileSystemNoSetUid = 2;
    public const uint RootFileSystemNoDevices = 4;
    public const uint RootFileSystemNoExecute = 8;
    public const uint DescriptorUnsafe = 1;
    public const uint SeccompFlagLog = 1;
    public const uint SeccompRuleOptional = 1;
    public const uint LandlockPathOptional = 1;

    public const int FailureExitCode = 125;
}

internal enum MessageType : ushort
{
    Spec = 1,
    Continue = 2,
    Abort = 3,
    Stage = 16,
    Ready = 17,
    Barrier = 18,
    Executed = 19,
    Failure = 20,
    Exited = 21,
    SeccompNotifyDescriptor = 22,
    OperationsDone = 23,
}

internal enum SpecTag : ushort
{
    Privilege = 1,
    Namespaces = 2,
    Network = 3,
    UserIdMap = 4,
    GroupIdMap = 5,
    Identity = 6,
    Capabilities = 7,
    ResourceLimit = 8,
    Environment = 9,
    Argument = 10,
    Executable = 11,
    WorkingDirectory = 12,
    Hostname = 13,
    RootFileSystem = 14,
    RootAdoption = 15,
    Mount = 16,
    Cgroup = 17,
    Descriptor = 18,
    Seccomp = 19,
    SeccompRule = 20,
    Lifetime = 21,
    Barriers = 22,
    Join = 23,
    Landlock = 24,
    LandlockPath = 25,
    LandlockPort = 26,
    RootFileSystemMount = 27,
    Mode = 28,
    OperationDirectory = 29,
    FileOperation = 30,
    RootFileSystemHandle = 31,
}

internal enum SpecMode : uint
{
    Process = 0,
    FileOperations = 1,
}

internal enum NetworkMode : uint
{
    Isolated = 0,
    Join = 1,
    Host = 2,
}

internal enum MountType : uint
{
    Tmpfs = 1,
    Bind = 2,
    Proc = 3,
    Devices = 4,
    Symlink = 5,
    FileSystem = 6,
    DirectoryFileDescriptor = 7,
}

internal enum FileSystemParameterKind : uint
{
    Flag = 1,
    String = 2,
    Directory = 3,
}

internal enum FileOperationKind : uint
{
    ChangeOwner = 1,
    ChangeMode = 2,
    MakeNode = 3,
    SetExtendedAttribute = 4,
    CloneTree = 5,
    RemoveTree = 6,
}

internal enum DescriptorKind : uint
{
    Close = 0,
    Null = 1,
    Zero = 2,
    Full = 3,
    Passed = 4,
    SandboxPath = 5,
}

[Flags]
internal enum BarrierSet : uint
{
    None = 0,
    AfterNamespaces = 1,
    BeforeExec = 2,
}
