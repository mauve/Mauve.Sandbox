using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using Mauve.Sandbox.Interop;

namespace Mauve.Sandbox.Protocol;

/// <summary>
/// Serializes a <see cref="SandboxSpec"/> into the launcher's version-1 record stream. Descriptors that
/// cross the socket are appended to <c>passed</c> in the order their indexes refer to.
/// </summary>
internal sealed class SpecWriter
{
    private readonly ArrayBufferWriter<byte> _buffer = new(4096);
    private readonly List<SafeHandle> _passed;

    private SpecWriter(List<SafeHandle> passed)
    {
        _passed = passed;
    }

    public static byte[] Write(
        SandboxSpec spec,
        SandboxBarrier[] barriers,
        IReadOnlyDictionary<int, SafeHandle> pipeEnds,
        List<SafeHandle> passed,
        SafeHandle? managedCgroup = null)
    {
        ArgumentNullException.ThrowIfNull(spec);
        var writer = new SpecWriter(passed);
        writer.WriteSpec(spec, barriers, pipeEnds, managedCgroup);
        if (writer._buffer.WrittenCount > LauncherProtocol.MaximumSpecBytes)
        {
            throw new SandboxException(
                SandboxErrorCodes.SpecRejected,
                SandboxFailureCategory.Spec,
                SandboxStage.Spec,
                0,
                "the serialized specification exceeds 256 KiB");
        }

        if (passed.Count > LauncherProtocol.MaximumPassedDescriptors)
        {
            throw new SandboxException(
                SandboxErrorCodes.SpecRejected,
                SandboxFailureCategory.Spec,
                SandboxStage.Spec,
                0,
                "the specification passes more than 64 descriptors");
        }

        return writer._buffer.WrittenSpan.ToArray();
    }

    internal static uint OpenFlags(SandboxOpenOptions options)
    {
        var flags = 0;
        if ((options & SandboxOpenOptions.Create) != 0)
        {
            flags |= LibC.OCreate;
        }

        if ((options & SandboxOpenOptions.Truncate) != 0)
        {
            flags |= LibC.OTruncate;
        }

        if ((options & SandboxOpenOptions.Append) != 0)
        {
            flags |= LibC.OAppend;
        }

        if ((options & SandboxOpenOptions.Exclusive) != 0)
        {
            flags |= LibC.OExclusive;
        }

        if ((options & SandboxOpenOptions.NoFollow) != 0)
        {
            flags |= LibC.ONoFollow;
        }

        return (uint)flags;
    }

    private static uint MountFlags(SandboxMountOptions options) => (uint)options & 0x1F;

    private static uint RootFileSystemFlags(SandboxMountOptions options) =>
        (uint)options & (LauncherProtocol.RootFileSystemReadOnly |
            LauncherProtocol.RootFileSystemNoSetUid |
            LauncherProtocol.RootFileSystemNoDevices |
            LauncherProtocol.RootFileSystemNoExecute);

    public static byte[] Write(SandboxFileOperationBatch batch, List<SafeHandle> passed)
    {
        ArgumentNullException.ThrowIfNull(batch);
        var writer = new SpecWriter(passed);
        writer.U32Record(SpecTag.Mode, (uint)SpecMode.FileOperations);
        writer.U32Record(SpecTag.Privilege, (uint)batch.Privilege);
        writer.U32Record(SpecTag.Namespaces, (uint)(SandboxNamespaces.User | SandboxNamespaces.Mount));
        foreach (var map in batch.UserIdMaps)
        {
            writer.IdMap(SpecTag.UserIdMap, map);
        }

        foreach (var map in batch.GroupIdMaps)
        {
            writer.IdMap(SpecTag.GroupIdMap, map);
        }

        foreach (var directory in batch.Directories)
        {
            writer.U32Record(SpecTag.OperationDirectory, writer.Pass(directory));
        }

        foreach (var operation in batch.Operations)
        {
            writer.WriteOperation(operation);
        }

        if (writer._buffer.WrittenCount > LauncherProtocol.MaximumSpecBytes)
        {
            throw new SandboxException(
                SandboxErrorCodes.SpecRejected,
                SandboxFailureCategory.Spec,
                SandboxStage.Spec,
                0,
                "the serialized specification exceeds 256 KiB");
        }

        if (passed.Count > LauncherProtocol.MaximumPassedDescriptors)
        {
            throw new SandboxException(
                SandboxErrorCodes.SpecRejected,
                SandboxFailureCategory.Spec,
                SandboxStage.Spec,
                0,
                "the specification passes more than 64 descriptors");
        }

        return writer._buffer.WrittenSpan.ToArray();
    }

    private void WriteSpec(SandboxSpec spec, SandboxBarrier[] barriers, IReadOnlyDictionary<int, SafeHandle> pipeEnds, SafeHandle? managedCgroup)
    {
        U32Record(SpecTag.Privilege, (uint)spec.Privilege);
        U32Record(SpecTag.Namespaces, (uint)spec.Namespaces);
        var network = spec.Network;
        var networkIndex = network.NamespaceHandle is null ? LauncherProtocol.NoIndex : Pass(network.NamespaceHandle);
        Record(SpecTag.Network, 12, span =>
        {
            Put(span, 0, (uint)network.Mode);
            Put(span, 4, networkIndex);
            Put(span, 8, network.LoopbackUp ? LauncherProtocol.NetworkLoopbackUp : 0);
        });
        foreach (var map in spec.UserIdMaps)
        {
            IdMap(SpecTag.UserIdMap, map);
        }

        foreach (var map in spec.GroupIdMaps)
        {
            IdMap(SpecTag.GroupIdMap, map);
        }

        Record(SpecTag.Identity, 12, span =>
        {
            Put(span, 0, spec.UserId);
            Put(span, 4, spec.GroupId);
            Put(span, 8, (spec.AllowRootIdentity ? LauncherProtocol.IdentityAllowRoot : 0) |
                (spec.TrustedNamespaceHost ? LauncherProtocol.IdentityTrustedNamespaceHost : 0));
        });

        var capabilities = 0UL;
        foreach (var capability in spec.Capabilities)
        {
            capabilities |= 1UL << (int)capability;
        }

        Record(SpecTag.Capabilities, 12, span =>
        {
            Put(span, 0, capabilities);
            Put(span, 8, spec.AmbientCapabilities ? LauncherProtocol.CapabilitiesAmbient : 0);
        });
        foreach (var limit in spec.ResourceLimits)
        {
            Record(SpecTag.ResourceLimit, 24, span =>
            {
                Put(span, 0, (uint)limit.Resource);
                Put(span, 4, 0U);
                Put(span, 8, limit.Soft);
                Put(span, 16, limit.Hard);
            });
        }

        foreach (var entry in spec.Environment)
        {
            StringRecord(SpecTag.Environment, entry);
        }

        foreach (var argument in spec.Arguments)
        {
            StringRecord(SpecTag.Argument, argument);
        }

        FlaggedStringRecord(SpecTag.Executable, spec.SearchPath ? LauncherProtocol.ExecutablePathSearch : 0, spec.Executable);
        StringRecord(SpecTag.WorkingDirectory, spec.WorkingDirectory);
        if (spec.Hostname is not null)
        {
            StringRecord(SpecTag.Hostname, spec.Hostname);
        }

        if (spec.RootFileSystem is not null)
        {
            FlaggedStringRecord(SpecTag.RootFileSystem, RootFileSystemFlags(spec.RootFileSystemOptions), spec.RootFileSystem);
        }

        if (spec.RootFileSystemHandle is { } rootHandle)
        {
            var source = Pass(rootHandle);
            Record(SpecTag.RootFileSystemHandle, 8, span =>
            {
                Put(span, 0, RootFileSystemFlags(spec.RootFileSystemOptions));
                Put(span, 4, source);
            });
        }

        if (spec.RootFileSystemMount is not null)
        {
            WriteMount(spec.RootFileSystemMount, SpecTag.RootFileSystemMount);
        }

        if (spec.RootAdoption is { } adoption)
        {
            FlaggedStringRecord(SpecTag.RootAdoption, (uint)adoption, spec.RootAdoptionPath ?? string.Empty);
        }

        foreach (var mount in spec.Mounts)
        {
            WriteMount(mount, SpecTag.Mount);
        }

        if ((managedCgroup ?? spec.Cgroup) is { } cgroup)
        {
            U32Record(SpecTag.Cgroup, Pass(cgroup));
        }

        foreach (var (target, descriptor) in spec.Descriptors)
        {
            WriteDescriptor(target, descriptor, pipeEnds);
        }

        WriteSeccomp(spec.Seccomp);
        if (spec.Landlock is not null)
        {
            WriteLandlock(spec.Landlock);
        }

        U32Record(SpecTag.Lifetime, (uint)spec.Lifetime);
        var barrierSet = 0U;
        foreach (var barrier in barriers)
        {
            barrierSet |= (uint)barrier;
        }

        U32Record(SpecTag.Barriers, barrierSet);
        if (spec.JoinProcess is not null)
        {
            U32Record(SpecTag.Join, Pass(spec.JoinProcess));
        }
    }

    private void WriteMount(SandboxMount mount, SpecTag tag)
    {
        var target = Encoding.UTF8.GetBytes(mount.Target);
        var source = Encoding.UTF8.GetBytes(mount.Source);
        var fileSystem = Encoding.UTF8.GetBytes(mount.FileSystemType);
        var modeOrSource = mount.SourceHandle is { } handle ? Pass(handle) : mount.Mode;
        var parameterLength = 0;
        foreach (var parameter in mount.Parameters)
        {
            parameterLength += 12 + Encoding.UTF8.GetByteCount(parameter.Key) +
                (parameter.DirectoryHandle is null ? Encoding.UTF8.GetByteCount(parameter.Value ?? string.Empty) : sizeof(uint));
        }

        Record(tag, 32 + target.Length + source.Length + fileSystem.Length + parameterLength, span =>
        {
            Put(span, 0, (uint)mount.Type);
            Put(span, 4, MountFlags(mount.Options));
            Put(span, 8, modeOrSource);
            Put(span, 12, (uint)target.Length);
            Put(span, 16, mount.Size);
            Put(span, 24, (uint)source.Length);
            Put(span, 28, (uint)fileSystem.Length);
            var offset = 32;
            target.CopyTo(span[offset..]);
            offset += target.Length;
            source.CopyTo(span[offset..]);
            offset += source.Length;
            fileSystem.CopyTo(span[offset..]);
            offset += fileSystem.Length;
            foreach (var parameter in mount.Parameters)
            {
                var key = Encoding.UTF8.GetBytes(parameter.Key);
                var value = Encoding.UTF8.GetBytes(parameter.Value ?? string.Empty);
                var directory = parameter.DirectoryHandle;
                var kind = directory is not null ? FileSystemParameterKind.Directory
                    : parameter.IsFlag ? FileSystemParameterKind.Flag : FileSystemParameterKind.String;
                Put(span, offset, (uint)kind);
                Put(span, offset + 4, (uint)key.Length);
                Put(span, offset + 8, directory is null ? (uint)value.Length : sizeof(uint));
                offset += 12;
                key.CopyTo(span[offset..]);
                offset += key.Length;
                if (directory is null)
                {
                    value.CopyTo(span[offset..]);
                    offset += value.Length;
                }
                else
                {
                    Put(span, offset, Pass(directory));
                    offset += sizeof(uint);
                }
            }
        });
    }

    private void WriteOperation(SandboxFileOperation operation)
    {
        var path = Encoding.UTF8.GetBytes(operation.Path);
        var secondPath = Encoding.UTF8.GetBytes(operation.SecondPath);
        Record(SpecTag.FileOperation, 48 + path.Length + secondPath.Length + operation.Value.Length, span =>
        {
            Put(span, 0, (uint)operation.Kind);
            Put(span, 4, checked((uint)operation.Directory));
            Put(span, 8, operation.SecondDirectory < 0 ? LauncherProtocol.NoIndex : checked((uint)operation.SecondDirectory));
            Put(span, 12, operation.First);
            Put(span, 16, operation.Second);
            Put(span, 20, operation.Third);
            Put(span, 24, operation.Fourth);
            Put(span, 28, (uint)path.Length);
            Put(span, 32, (uint)secondPath.Length);
            Put(span, 36, (uint)operation.Value.Length);
            Put(span, 40, 0U);
            Put(span, 44, 0U);
            var offset = 48;
            path.CopyTo(span[offset..]);
            offset += path.Length;
            secondPath.CopyTo(span[offset..]);
            offset += secondPath.Length;
            operation.Value.CopyTo(span[offset..]);
        });
    }

    private void WriteDescriptor(int target, SandboxDescriptor descriptor, IReadOnlyDictionary<int, SafeHandle> pipeEnds)
    {
        var kind = descriptor.Source switch
        {
            SandboxDescriptor.DescriptorSource.Close => DescriptorKind.Close,
            SandboxDescriptor.DescriptorSource.Null => DescriptorKind.Null,
            SandboxDescriptor.DescriptorSource.Zero => DescriptorKind.Zero,
            SandboxDescriptor.DescriptorSource.Full => DescriptorKind.Full,
            SandboxDescriptor.DescriptorSource.SandboxPath => DescriptorKind.SandboxPath,
            SandboxDescriptor.DescriptorSource.Handle or SandboxDescriptor.DescriptorSource.Pipe => DescriptorKind.Passed,
            _ => throw new ArgumentOutOfRangeException(nameof(descriptor)),
        };
        var source = descriptor.Source switch
        {
            SandboxDescriptor.DescriptorSource.Handle => Pass(descriptor.Handle!),
            SandboxDescriptor.DescriptorSource.Pipe => Pass(pipeEnds[target]),
            SandboxDescriptor.DescriptorSource.Close or SandboxDescriptor.DescriptorSource.Null or SandboxDescriptor.DescriptorSource.Zero or
                SandboxDescriptor.DescriptorSource.Full or SandboxDescriptor.DescriptorSource.SandboxPath => LauncherProtocol.NoIndex,
            _ => throw new ArgumentOutOfRangeException(nameof(descriptor)),
        };
        var path = Encoding.UTF8.GetBytes(descriptor.Path ?? string.Empty);
        Record(SpecTag.Descriptor, 32 + path.Length, span =>
        {
            Put(span, 0, (uint)target);
            Put(span, 4, (uint)kind);
            Put(span, 8, source);
            Put(span, 12, kind == DescriptorKind.Close ? 0U : (uint)descriptor.Access);
            Put(span, 16, descriptor.AllowUnsafe ? LauncherProtocol.DescriptorUnsafe : 0);
            Put(span, 20, kind == DescriptorKind.SandboxPath ? OpenFlags(descriptor.OpenOptions) : 0);
            Put(span, 24, descriptor.Mode);
            Put(span, 28, 0U);
            path.CopyTo(span[32..]);
        });
    }

    private void WriteSeccomp(SeccompPolicy policy)
    {
        Record(SpecTag.Seccomp, 12, span =>
        {
            Put(span, 0, (uint)policy.DefaultAction.Kind);
            Put(span, 4, policy.DefaultAction.ErrorNumber);
            Put(span, 8, policy.LogDenials ? LauncherProtocol.SeccompFlagLog : 0);
        });
        foreach (var rule in policy.Rules)
        {
            var name = Encoding.UTF8.GetBytes(rule.Name);
            Record(SpecTag.SeccompRule, 16 + (rule.Arguments.Count * 24) + name.Length, span =>
            {
                Put(span, 0, (uint)rule.Action.Kind);
                Put(span, 4, rule.Action.ErrorNumber);
                Put(span, 8, rule.Optional ? LauncherProtocol.SeccompRuleOptional : 0);
                Put(span, 12, (uint)rule.Arguments.Count);
                var offset = 16;
                foreach (var argument in rule.Arguments)
                {
                    Put(span, offset, (uint)argument.Index);
                    Put(span, offset + 4, (uint)argument.Comparison);
                    Put(span, offset + 8, argument.Value);
                    Put(span, offset + 16, argument.Mask);
                    offset += 24;
                }

                name.CopyTo(span[offset..]);
            });
        }
    }

    private void WriteLandlock(LandlockPolicy policy)
    {
        Record(SpecTag.Landlock, 24, span =>
        {
            Put(span, 0, (ulong)policy.HandledFileSystem);
            Put(span, 8, (ulong)policy.HandledNetwork);
            Put(span, 16, (ulong)policy.Scopes);
        });
        foreach (var rule in policy.PathRules)
        {
            var path = Encoding.UTF8.GetBytes(rule.Path);
            Record(SpecTag.LandlockPath, 16 + path.Length, span =>
            {
                Put(span, 0, (ulong)rule.Access);
                Put(span, 8, rule.Optional ? LauncherProtocol.LandlockPathOptional : 0);
                Put(span, 12, 0U);
                path.CopyTo(span[16..]);
            });
        }

        foreach (var rule in policy.PortRules)
        {
            Record(SpecTag.LandlockPort, 16, span =>
            {
                Put(span, 0, (ulong)rule.Access);
                Put(span, 8, (ulong)rule.Port);
            });
        }
    }

    private uint Pass(SafeHandle handle)
    {
        var index = _passed.IndexOf(handle);
        if (index >= 0)
        {
            return (uint)index;
        }

        _passed.Add(handle);
        return (uint)(_passed.Count - 1);
    }

    private void IdMap(SpecTag tag, SandboxIdMapping map) =>
        Record(tag, 12, span =>
        {
            Put(span, 0, map.Inside);
            Put(span, 4, map.Outside);
            Put(span, 8, map.Count);
        });

    private void U32Record(SpecTag tag, uint value) => Record(tag, 4, span => Put(span, 0, value));

    private void StringRecord(SpecTag tag, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        Record(tag, bytes.Length, span => bytes.CopyTo(span));
    }

    private void FlaggedStringRecord(SpecTag tag, uint flags, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        Record(tag, 4 + bytes.Length, span =>
        {
            Put(span, 0, flags);
            bytes.CopyTo(span[4..]);
        });
    }

    private void Record(SpecTag tag, int length, SpanAction write)
    {
        var span = _buffer.GetSpan(LauncherProtocol.RecordHeaderSize + length)[..(LauncherProtocol.RecordHeaderSize + length)];
        span.Clear();
        BinaryPrimitives.WriteUInt16LittleEndian(span, (ushort)tag);
        BinaryPrimitives.WriteUInt16LittleEndian(span[2..], 0);
        BinaryPrimitives.WriteUInt32LittleEndian(span[4..], (uint)length);
        write(span[LauncherProtocol.RecordHeaderSize..]);
        _buffer.Advance(span.Length);
    }

    private static void Put(Span<byte> span, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(span[offset..], value);

    private static void Put(Span<byte> span, int offset, ulong value) =>
        BinaryPrimitives.WriteUInt64LittleEndian(span[offset..], value);

    private delegate void SpanAction(Span<byte> span);
}
