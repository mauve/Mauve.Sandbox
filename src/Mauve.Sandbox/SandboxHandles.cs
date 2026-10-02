using Mauve.Sandbox.Interop;
using Microsoft.Win32.SafeHandles;

namespace Mauve.Sandbox;

/// <summary>
/// Opens the kernel object handles a <see cref="SandboxBuilder"/> spec references: cgroup2
/// directories, namespace files, and processes. Every handle is close-on-exec and opened without
/// following a final symbolic link, so a spec names exactly the object that was checked.
/// </summary>
public static class SandboxHandles
{
    /// <summary>Opens a directory (for example a cgroup2 directory) for <see cref="SandboxBuilder.WithCgroup"/>.</summary>
    public static SafeFileHandle OpenDirectory(string path) =>
        OpenPath(path, LibC.OReadOnly | LibC.ODirectory, "open directory");

    /// <summary>Opens a namespace file (for example a bind-mounted network namespace) for <see cref="SandboxNetwork.Join"/>.</summary>
    public static SafeFileHandle OpenNamespace(string path) =>
        OpenPath(path, LibC.OReadOnly, "open namespace");

    /// <summary>Opens a pidfd for <paramref name="processId"/>, for <see cref="SandboxBuilder.JoinExisting"/>.</summary>
    public static SafeFileHandle OpenProcess(int processId) =>
        new(ProcessDescriptor.Open(processId), ownsHandle: true);

    private static SafeFileHandle OpenPath(string path, int flags, string operation)
    {
        if (!SandboxPaths.IsAbsoluteNormalized(path))
        {
            throw new ArgumentException("The path must be absolute and normalized.", nameof(path));
        }

        var descriptor = LibC.Open(path, flags | LibC.OCloexec | LibC.ONoFollow, 0);
        return descriptor < 0
            ? throw ProcessDescriptor.LastError(operation)
            : new SafeFileHandle(descriptor, ownsHandle: true);
    }
}
