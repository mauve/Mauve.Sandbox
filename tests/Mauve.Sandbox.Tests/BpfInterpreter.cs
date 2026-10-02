using System.Buffers.Binary;
using Mauve.Sandbox.Bpf;

namespace Mauve.Sandbox.Tests;

/// <summary>
/// Executes the eBPF subset emitted by <see cref="CgroupPrograms"/> against a context buffer, with the
/// kernel's 32-bit ALU and JMP32 semantics on a little-endian host. Reading an uninitialized register, a
/// backward or out-of-range jump, or an unknown opcode fails the test, mirroring verifier rejection.
/// </summary>
internal static class BpfInterpreter
{
    private const int ContextRegister = 1;

    public static ulong Run(BpfInstruction[] program, ReadOnlySpan<byte> context)
    {
        var registers = new ulong[11];
        var initialized = new bool[11];
        initialized[ContextRegister] = true;
        var pc = 0;
        while (true)
        {
            Assert.InRange(pc, 0, program.Length - 1);
            var instruction = program[pc++];
            var destination = instruction.Destination;
            switch (instruction.Code)
            {
                case BpfOpcode.LoadWord:
                    Assert.Equal(ContextRegister, instruction.Source);
                    Assert.InRange(instruction.Offset, 0, context.Length - 4);
                    Assert.Equal(0, instruction.Offset % 4);
                    Set(destination, BinaryPrimitives.ReadUInt32LittleEndian(context[instruction.Offset..]));
                    break;
                case BpfOpcode.And32Immediate:
                    Set(destination, (uint)Get(destination) & unchecked((uint)instruction.Immediate));
                    break;
                case BpfOpcode.RightShift32Immediate:
                    Assert.InRange(instruction.Immediate, 0, 31);
                    Set(destination, (uint)Get(destination) >> instruction.Immediate);
                    break;
                case BpfOpcode.Move32Register:
                    Set(destination, (uint)Get(instruction.Source));
                    break;
                case BpfOpcode.ToBigEndian:
                    Set(destination, instruction.Immediate switch
                    {
                        16 => BinaryPrimitives.ReverseEndianness((ushort)Get(destination)),
                        32 => BinaryPrimitives.ReverseEndianness((uint)Get(destination)),
                        _ => throw new InvalidOperationException("unsupported byte swap width"),
                    });
                    break;
                case BpfOpcode.Move64Immediate:
                    Set(destination, unchecked((ulong)(long)instruction.Immediate));
                    break;
                case BpfOpcode.Jump:
                    pc = Target(pc, instruction.Offset, program.Length);
                    break;
                case BpfOpcode.JumpEqual32Immediate:
                case BpfOpcode.JumpNotEqual32Immediate:
                case BpfOpcode.JumpGreater32Immediate:
                case BpfOpcode.JumpLess32Immediate:
                    var left = (uint)Get(destination);
                    var right = unchecked((uint)instruction.Immediate);
                    var taken = instruction.Code switch
                    {
                        BpfOpcode.JumpEqual32Immediate => left == right,
                        BpfOpcode.JumpNotEqual32Immediate => left != right,
                        BpfOpcode.JumpGreater32Immediate => left > right,
                        _ => left < right,
                    };
                    if (taken)
                    {
                        pc = Target(pc, instruction.Offset, program.Length);
                    }

                    break;
                case BpfOpcode.Exit:
                    return Get(0);
                default:
                    throw new InvalidOperationException($"unexpected opcode 0x{instruction.Code:x2}");
            }
        }

        ulong Get(byte register)
        {
            Assert.True(register < registers.Length && initialized[register], $"r{register} is read before it is written");
            return registers[register];
        }

        void Set(byte register, ulong value)
        {
            Assert.True(register < 10, $"r{register} is not writable");
            registers[register] = value;
            initialized[register] = true;
        }
    }

    private static int Target(int pc, short offset, int length)
    {
        Assert.True(offset >= 0, "backward jumps are rejected");
        Assert.InRange(pc + offset, 0, length - 1);
        return pc + offset;
    }
}
