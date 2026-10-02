using System.Buffers.Binary;
using System.Text;

namespace Mauve.Sandbox.Tests;

/// <summary>Decodes the launcher spec record stream the same way <c>parse_spec</c> walks it.</summary>
internal static class SpecRecords
{
    internal static List<(ushort Tag, byte[] Payload)> Read(ReadOnlySpan<byte> payload)
    {
        var records = new List<(ushort, byte[])>();
        while (!payload.IsEmpty)
        {
            Assert.True(payload.Length >= 8, "truncated record header");
            var tag = BinaryPrimitives.ReadUInt16LittleEndian(payload);
            Assert.Equal(0, BinaryPrimitives.ReadUInt16LittleEndian(payload[2..]));
            var length = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(payload[4..]));
            Assert.True(payload.Length >= 8 + length, "truncated record payload");
            records.Add((tag, payload.Slice(8, length).ToArray()));
            payload = payload[(8 + length)..];
        }

        return records;
    }

    internal static byte[] Single(List<(ushort Tag, byte[] Payload)> records, ushort tag) =>
        Assert.Single(records, record => record.Tag == tag).Payload;

    internal static uint U32(byte[] payload, int offset = 0) =>
        BinaryPrimitives.ReadUInt32LittleEndian(payload.AsSpan(offset));

    internal static ulong U64(byte[] payload, int offset) =>
        BinaryPrimitives.ReadUInt64LittleEndian(payload.AsSpan(offset));

    internal static string Text(byte[] payload, int offset = 0) =>
        Encoding.UTF8.GetString(payload.AsSpan(offset));
}
