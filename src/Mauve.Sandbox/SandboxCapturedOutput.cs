namespace Mauve.Sandbox;

/// <summary>Raw stdout and stderr retained by bounded capture.</summary>
/// <param name="StandardOutput">The retained prefix of stdout.</param>
/// <param name="StandardError">The retained prefix of stderr.</param>
/// <param name="Truncated">Whether bytes were discarded after the combined limit was reached.</param>
public sealed record SandboxCapturedOutput(
    ReadOnlyMemory<byte> StandardOutput,
    ReadOnlyMemory<byte> StandardError,
    bool Truncated);
