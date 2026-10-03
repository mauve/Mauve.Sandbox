namespace Mauve.Sandbox;

/// <summary>A launcher path and its pinned lowercase hexadecimal SHA-256 digest.</summary>
internal sealed record SandboxLauncherPin(string Path, string Sha256);
