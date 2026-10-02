using Mauve.Sandbox.Protocol;

namespace Mauve.Sandbox;

/// <summary>Validation shared by the builder and model factories; mirrors the launcher's rules.</summary>
internal static class SandboxPaths
{
    private const int NameMaximum = 255;

    public static void RequireString(string? value, string parameter, bool allowEmpty)
    {
        ArgumentNullException.ThrowIfNull(value, parameter);
        if (!allowEmpty && value.Length == 0)
        {
            throw new ArgumentException("The value must not be empty.", parameter);
        }

        if (value.Contains('\0', StringComparison.Ordinal) || value.Contains('\n', StringComparison.Ordinal))
        {
            throw new ArgumentException("The value must not contain NUL or newline characters.", parameter);
        }

        if (System.Text.Encoding.UTF8.GetByteCount(value) >= LauncherProtocol.MaximumString)
        {
            throw new ArgumentException($"The value must be shorter than {LauncherProtocol.MaximumString} UTF-8 bytes.", parameter);
        }
    }

    public static bool IsAbsoluteNormalized(string? path)
    {
        if (string.IsNullOrEmpty(path) || path[0] != '/')
        {
            return false;
        }

        if (path.Length == 1)
        {
            return true;
        }

        if (path[^1] == '/')
        {
            return false;
        }

        foreach (var range in path.AsSpan(1).Split('/'))
        {
            var component = path.AsSpan(1)[range];
            if (component.Length == 0 || component.Length > NameMaximum || component is "." or "..")
            {
                return false;
            }
        }

        return true;
    }

    public static void RequireAbsolute(string? path, string parameter)
    {
        RequireString(path, parameter, allowEmpty: false);
        if (!IsAbsoluteNormalized(path))
        {
            throw new ArgumentException(
                "The path must be absolute and normalized (no empty, '.', or '..' components and no trailing slash).",
                parameter);
        }
    }

    public static void RequireMountTarget(string? path, string parameter)
    {
        RequireAbsolute(path, parameter);
        if (path == "/")
        {
            throw new ArgumentException("A mount target cannot be the sandbox root.", parameter);
        }
    }

    public static bool IsValidEnvironmentName(ReadOnlySpan<char> name)
    {
        if (name.IsEmpty || !(char.IsAsciiLetter(name[0]) || name[0] == '_'))
        {
            return false;
        }

        foreach (var character in name[1..])
        {
            if (!(char.IsAsciiLetterOrDigit(character) || character == '_'))
            {
                return false;
            }
        }

        return true;
    }
}
