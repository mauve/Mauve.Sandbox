using System.Buffers.Binary;

namespace Mauve.Sandbox.Bpf;

/// <summary>One eBPF instruction (struct bpf_insn).</summary>
internal readonly record struct BpfInstruction(byte Code, byte Destination, byte Source, short Offset, int Immediate)
{
    public const int Size = 8;

    public void WriteTo(Span<byte> destination)
    {
        destination[0] = Code;
        destination[1] = (byte)((Destination & 0xf) | ((Source & 0xf) << 4));
        BinaryPrimitives.WriteInt16LittleEndian(destination[2..], Offset);
        BinaryPrimitives.WriteInt32LittleEndian(destination[4..], Immediate);
    }
}

/// <summary>The opcode subset the generators emit (and the test interpreter executes).</summary>
internal static class BpfOpcode
{
    public const byte LoadWord = 0x61;
    public const byte And32Immediate = 0x54;
    public const byte RightShift32Immediate = 0x74;
    public const byte Move32Register = 0xbc;
    public const byte ToBigEndian = 0xdc;
    public const byte Move64Immediate = 0xb7;
    public const byte Jump = 0x05;
    public const byte Exit = 0x95;
    public const byte JumpEqual32Immediate = 0x16;
    public const byte JumpNotEqual32Immediate = 0x56;
    public const byte JumpGreater32Immediate = 0x26;
    public const byte JumpLess32Immediate = 0xa6;
}

/// <summary>A forward-label eBPF assembler for small, loop-free programs.</summary>
internal sealed class BpfAssembler
{
    public const int MaximumInstructions = 4096;

    private readonly List<BpfInstruction> _code = [];
    private readonly List<int> _labels = [];
    private readonly List<(int Index, int Label)> _fixups = [];

    public int NewLabel()
    {
        _labels.Add(-1);
        return _labels.Count - 1;
    }

    public void Mark(int label) => _labels[label] = _code.Count;

    public void LoadWord(byte destination, byte source, short offset) =>
        _code.Add(new BpfInstruction(BpfOpcode.LoadWord, destination, source, offset, 0));

    public void And32(byte register, uint mask) =>
        _code.Add(new BpfInstruction(BpfOpcode.And32Immediate, register, 0, 0, unchecked((int)mask)));

    public void RightShift32(byte register, int bits) =>
        _code.Add(new BpfInstruction(BpfOpcode.RightShift32Immediate, register, 0, 0, bits));

    public void Move32(byte destination, byte source) =>
        _code.Add(new BpfInstruction(BpfOpcode.Move32Register, destination, source, 0, 0));

    /// <summary>Converts the low <paramref name="bits"/> of a network-order value to host order (little-endian hosts).</summary>
    public void ToHostOrder(byte register, int bits) =>
        _code.Add(new BpfInstruction(BpfOpcode.ToBigEndian, register, 0, 0, bits));

    public void Return(int value)
    {
        _code.Add(new BpfInstruction(BpfOpcode.Move64Immediate, 0, 0, 0, value));
        _code.Add(new BpfInstruction(BpfOpcode.Exit, 0, 0, 0, 0));
    }

    public void JumpIf(byte opcode, byte register, uint value, int label)
    {
        _fixups.Add((_code.Count, label));
        _code.Add(new BpfInstruction(opcode, register, 0, 0, unchecked((int)value)));
    }

    public void Jump(int label)
    {
        _fixups.Add((_code.Count, label));
        _code.Add(new BpfInstruction(BpfOpcode.Jump, 0, 0, 0, 0));
    }

    public BpfInstruction[] Build()
    {
        if (_code.Count > MaximumInstructions)
        {
            throw new InvalidOperationException("The eBPF program exceeds 4096 instructions.");
        }

        var code = _code.ToArray();
        foreach (var (index, label) in _fixups)
        {
            var target = _labels[label];
            var offset = target - index - 1;
            if (target < 0 || offset < 0 || offset > short.MaxValue)
            {
                throw new InvalidOperationException("An eBPF jump target is unbound or not forward.");
            }

            code[index] = code[index] with { Offset = (short)offset };
        }

        return code;
    }
}
