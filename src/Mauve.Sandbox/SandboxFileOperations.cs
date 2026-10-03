using System.Runtime.InteropServices;
using Mauve.Sandbox.Protocol;

namespace Mauve.Sandbox;

/// <summary>A completed launcher-executed file-operation batch result.</summary>
/// <param name="CompletedOperations">The number of operations completed before the launcher reported success.</param>
public sealed record SandboxFileOperationResult(int CompletedOperations);

/// <summary>Clone behavior for <see cref="SandboxFileOperationBatchBuilder.CloneTree"/>.</summary>
[Flags]
public enum SandboxCloneOptions
{
    /// <summary>Use reflink when available, then copy fallbacks.</summary>
    None = 0,

    /// <summary>Fail if the kernel/filesystem cannot create a reflink.</summary>
    RequireReflink = 1,
}

/// <summary>Node kinds supported by <see cref="SandboxFileOperationBatchBuilder.MakeNode"/>.</summary>
public enum SandboxNodeType
{
    /// <summary>Not a valid node type; rejected by the builder.</summary>
    None = 0,

    /// <summary>A FIFO created with <c>mknodat</c>.</summary>
    Fifo = 1,

    /// <summary>A character device created with <c>mknodat</c>.</summary>
    CharacterDevice = 2,

    /// <summary>A block device created with <c>mknodat</c>.</summary>
    BlockDevice = 3,
}

/// <summary>
/// Immutable batch of bounded file operations run by the launcher as root inside a new user and mount
/// namespace. No workload is executed, so seccomp is not required; the launcher performs only the
/// enumerated operations after validating the complete batch.
/// </summary>
public sealed class SandboxFileOperationBatch
{
    internal SandboxFileOperationBatch(SandboxFileOperationBatchBuilder builder, SandboxPrivilege privilege)
    {
        Privilege = privilege;
        UserIdMaps = [.. builder.UserIdMapsValue];
        GroupIdMaps = [.. builder.GroupIdMapsValue];
        Directories = [.. builder.DirectoriesValue];
        Operations = [.. builder.OperationsValue];
    }

    /// <summary>Creates a mutable builder for a new batch.</summary>
    public static SandboxFileOperationBatchBuilder Create() => new();

    /// <summary>The resolved privilege mode; never <see cref="SandboxPrivilege.Auto"/>.</summary>
    public SandboxPrivilege Privilege { get; }

    /// <summary>The user ID mappings written for the operation namespace.</summary>
    public IReadOnlyList<SandboxIdMapping> UserIdMaps { get; }

    /// <summary>The group ID mappings written for the operation namespace.</summary>
    public IReadOnlyList<SandboxIdMapping> GroupIdMaps { get; }

    internal IReadOnlyList<SafeHandle> Directories { get; }

    internal IReadOnlyList<SandboxFileOperation> Operations { get; }
}

/// <summary>Builder for <see cref="SandboxFileOperationBatch"/>.</summary>
public sealed class SandboxFileOperationBatchBuilder
{
    internal readonly List<SafeHandle> DirectoriesValue = [];
    internal readonly List<SandboxFileOperation> OperationsValue = [];
    internal List<SandboxIdMapping> UserIdMapsValue { get; } = [];
    internal List<SandboxIdMapping> GroupIdMapsValue { get; } = [];
    private SandboxPrivilege _privilege = SandboxPrivilege.Auto;

    /// <summary>Sets the privilege mode required for the batch.</summary>
    public SandboxFileOperationBatchBuilder WithPrivilege(SandboxPrivilege privilege)
    {
        if (privilege is < SandboxPrivilege.Auto or > SandboxPrivilege.Rootless)
        {
            throw new ArgumentOutOfRangeException(nameof(privilege));
        }

        _privilege = privilege;
        return this;
    }

    /// <summary>Adds a user ID range mapping from the operation namespace to the parent namespace.</summary>
    public SandboxFileOperationBatchBuilder WithUserMap(uint inside, uint outside, uint count = 1)
    {
        AddMap(UserIdMapsValue, inside, outside, count, nameof(count));
        return this;
    }

    /// <summary>Adds a user ID range mapping from the operation namespace to the parent namespace.</summary>
    public SandboxFileOperationBatchBuilder WithUserMap(SandboxIdMapping mapping) =>
        WithUserMap(mapping.Inside, mapping.Outside, mapping.Count);

    /// <summary>Adds a group ID range mapping from the operation namespace to the parent namespace.</summary>
    public SandboxFileOperationBatchBuilder WithGroupMap(uint inside, uint outside, uint count = 1)
    {
        AddMap(GroupIdMapsValue, inside, outside, count, nameof(count));
        return this;
    }

    /// <summary>Adds a group ID range mapping from the operation namespace to the parent namespace.</summary>
    public SandboxFileOperationBatchBuilder WithGroupMap(SandboxIdMapping mapping) =>
        WithGroupMap(mapping.Inside, mapping.Outside, mapping.Count);

    /// <summary>Adds a directory descriptor passed to the launcher and returns its directory index.</summary>
    public int AddDirectory(SafeHandle directory)
    {
        ArgumentNullException.ThrowIfNull(directory);
        if (directory.IsInvalid)
        {
            throw new ArgumentException("The directory handle is invalid.", nameof(directory));
        }

        if (DirectoriesValue.Count == LauncherProtocol.MaximumPassedDescriptors)
        {
            throw new InvalidOperationException("At most 64 operation directories are supported.");
        }

        DirectoriesValue.Add(directory);
        return DirectoriesValue.Count - 1;
    }

    /// <summary>Runs <c>fchownat(AT_SYMLINK_NOFOLLOW)</c> for a path beneath a passed directory.</summary>
    public SandboxFileOperationBatchBuilder ChangeOwner(int directory, string relativePath, uint userId, uint groupId) =>
        Add(SandboxFileOperation.ChangeOwner(RequireDirectory(directory), relativePath, userId, groupId));

    /// <summary>Runs <c>fchmodat</c> for a non-symlink path beneath a passed directory.</summary>
    public SandboxFileOperationBatchBuilder ChangeMode(int directory, string relativePath, uint mode) =>
        Add(SandboxFileOperation.ChangeMode(RequireDirectory(directory), relativePath, mode));

    /// <summary>Creates a FIFO, character device, or block device beneath a passed directory.</summary>
    public SandboxFileOperationBatchBuilder MakeNode(
        int directory,
        string relativePath,
        SandboxNodeType type,
        uint mode,
        uint major,
        uint minor) =>
        Add(SandboxFileOperation.MakeNode(RequireDirectory(directory), relativePath, type, mode, major, minor));

    /// <summary>Sets one extended attribute on a non-symlink path beneath a passed directory.</summary>
    public SandboxFileOperationBatchBuilder SetExtendedAttribute(
        int directory,
        string relativePath,
        string name,
        ReadOnlySpan<byte> value) =>
        Add(SandboxFileOperation.SetExtendedAttribute(RequireDirectory(directory), relativePath, name, value));

    /// <summary>Clones a source tree to a destination path that must not exist.</summary>
    public SandboxFileOperationBatchBuilder CloneTree(
        int sourceDirectory,
        string sourcePath,
        int destinationDirectory,
        string destinationPath,
        SandboxCloneOptions options) =>
        Add(SandboxFileOperation.CloneTree(
            RequireDirectory(sourceDirectory),
            sourcePath,
            RequireDirectory(destinationDirectory),
            destinationPath,
            options));

    /// <summary>Removes a tree if present; a missing path is not an error.</summary>
    public SandboxFileOperationBatchBuilder RemoveTree(int directory, string relativePath) =>
        Add(SandboxFileOperation.RemoveTree(RequireDirectory(directory), relativePath));

    /// <summary>Validates the whole batch and returns an immutable copy.</summary>
    public SandboxFileOperationBatch Build()
    {
        var privilege = SandboxBuilder.ResolvePrivilege(_privilege);
        var effectiveUser = Interop.LibC.GetEffectiveUserId();
        var effectiveGroup = Interop.LibC.GetEffectiveGroupId();
        if (UserIdMapsValue.Count == 0 && GroupIdMapsValue.Count == 0)
        {
            UserIdMapsValue.Add(new SandboxIdMapping(0, effectiveUser, 1));
            GroupIdMapsValue.Add(new SandboxIdMapping(0, effectiveGroup, 1));
        }

        if (privilege == SandboxPrivilege.Root && effectiveUser != 0)
        {
            throw new SandboxException(
                SandboxErrorCodes.Unsupported,
                SandboxFailureCategory.Unsupported,
                SandboxStage.Spec,
                1,
                "root privilege requires effective uid 0");
        }

        if (privilege == SandboxPrivilege.Rootless)
        {
            if (effectiveUser == 0)
            {
                throw Reject("rootless privilege requires a non-root caller");
            }

            if (UserIdMapsValue.Count != 1 || UserIdMapsValue[0].Count != 1 || UserIdMapsValue[0].Outside != effectiveUser ||
                GroupIdMapsValue.Count != 1 || GroupIdMapsValue[0].Count != 1 || GroupIdMapsValue[0].Outside != effectiveGroup)
            {
                throw Reject("rootless file-operation batches map exactly the caller's uid and gid with count 1");
            }
        }

        if (DirectoriesValue.Count == 0)
        {
            throw Reject("at least one operation directory is required");
        }

        if (OperationsValue.Count == 0)
        {
            throw Reject("at least one file operation is required");
        }

        return new SandboxFileOperationBatch(this, privilege);
    }

    private static void AddMap(List<SandboxIdMapping> maps, uint inside, uint outside, uint count, string parameter)
    {
        ArgumentOutOfRangeException.ThrowIfZero(count, parameter);
        if ((ulong)inside + count > uint.MaxValue || (ulong)outside + count > uint.MaxValue)
        {
            throw new ArgumentOutOfRangeException(parameter, "The id range overflows 32 bits.");
        }

        if (maps.Count == LauncherProtocol.MaximumIdMaps)
        {
            throw new InvalidOperationException("At most 8 id map entries are supported.");
        }

        maps.Add(new SandboxIdMapping(inside, outside, count));
    }

    private SandboxFileOperationBatchBuilder Add(SandboxFileOperation operation)
    {
        if (OperationsValue.Count == LauncherProtocol.MaximumFileOperations)
        {
            throw new InvalidOperationException("At most 65536 file operations are supported.");
        }

        OperationsValue.Add(operation);
        return this;
    }

    private int RequireDirectory(int directory)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(directory);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(directory, DirectoriesValue.Count);
        return directory;
    }

    private static SandboxException Reject(string detail) =>
        new(SandboxErrorCodes.SpecRejected, SandboxFailureCategory.Spec, SandboxStage.Spec, 0, detail);
}

internal sealed record SandboxFileOperation(
    FileOperationKind Kind,
    int Directory,
    string Path,
    int SecondDirectory,
    string SecondPath,
    uint First,
    uint Second,
    uint Third,
    uint Fourth,
    byte[] Value)
{
    public static SandboxFileOperation ChangeOwner(int directory, string path, uint userId, uint groupId)
    {
        SandboxPaths.RequireRelativePath(path, nameof(path), allowDot: false);
        return new(FileOperationKind.ChangeOwner, directory, path, -1, string.Empty, userId, groupId, 0, 0, []);
    }

    public static SandboxFileOperation ChangeMode(int directory, string path, uint mode)
    {
        SandboxPaths.RequireRelativePath(path, nameof(path), allowDot: false);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(mode, 4095U);
        return new(FileOperationKind.ChangeMode, directory, path, -1, string.Empty, mode, 0, 0, 0, []);
    }

    public static SandboxFileOperation MakeNode(int directory, string path, SandboxNodeType type, uint mode, uint major, uint minor)
    {
        SandboxPaths.RequireRelativePath(path, nameof(path), allowDot: false);
        if (type is < SandboxNodeType.Fifo or > SandboxNodeType.BlockDevice)
        {
            throw new ArgumentOutOfRangeException(nameof(type));
        }

        ArgumentOutOfRangeException.ThrowIfGreaterThan(mode, 4095U);
        return new(FileOperationKind.MakeNode, directory, path, -1, string.Empty, (uint)type, mode, major, minor, []);
    }

    public static SandboxFileOperation SetExtendedAttribute(int directory, string path, string name, ReadOnlySpan<byte> value)
    {
        SandboxPaths.RequireRelativePath(path, nameof(path), allowDot: false);
        SandboxPaths.RequireString(name, nameof(name), allowEmpty: false);
        if (value.Length > LauncherProtocol.MaximumString)
        {
            throw new ArgumentOutOfRangeException(nameof(value), "Extended attribute values must be at most 4096 bytes.");
        }

        return new(FileOperationKind.SetExtendedAttribute, directory, path, -1, string.Empty, 0, 0, 0, 0, value.ToArray())
        {
            SecondPath = name,
        };
    }

    public static SandboxFileOperation CloneTree(
        int sourceDirectory,
        string sourcePath,
        int destinationDirectory,
        string destinationPath,
        SandboxCloneOptions options)
    {
        SandboxPaths.RequireRelativePath(sourcePath, nameof(sourcePath), allowDot: true);
        SandboxPaths.RequireRelativePath(destinationPath, nameof(destinationPath), allowDot: false);
        if ((options & ~SandboxCloneOptions.RequireReflink) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options));
        }

        return new(
            FileOperationKind.CloneTree,
            sourceDirectory,
            sourcePath,
            destinationDirectory,
            destinationPath,
            (uint)options,
            0,
            0,
            0,
            []);
    }

    public static SandboxFileOperation RemoveTree(int directory, string path)
    {
        SandboxPaths.RequireRelativePath(path, nameof(path), allowDot: true);
        return new(FileOperationKind.RemoveTree, directory, path, -1, string.Empty, 0, 0, 0, 0, []);
    }
}
