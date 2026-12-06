namespace Mauve.Sandbox;

/// <summary>Shared structural validation for rootless id maps that may include subordinate ranges.</summary>
internal static class SandboxRootlessIdMaps
{
    /// <summary>
    /// A rootless map must contain exactly one single-id entry for the caller; any further
    /// entries are subordinate ranges that must not include the host root or overlap one
    /// another. Authorization of subordinate ranges belongs to the setuid mapping helpers.
    /// </summary>
    public static string? Validate(IReadOnlyList<SandboxIdMapping> maps, uint caller, string kind)
    {
        var callerEntries = 0;
        for (var i = 0; i < maps.Count; i++)
        {
            var map = maps[i];
            var outsideEnd = (ulong)map.Outside + map.Count;
            if (map.Outside == 0)
            {
                return $"rootless {kind} maps cannot include host id 0";
            }

            if (map.Outside <= caller && caller < outsideEnd)
            {
                if (map.Outside != caller || map.Count != 1)
                {
                    return $"rootless {kind} maps map the caller's own id only as a single-id entry";
                }

                callerEntries++;
            }

            for (var j = i + 1; j < maps.Count; j++)
            {
                var other = maps[j];
                if (Overlaps(map.Outside, map.Count, other.Outside, other.Count) ||
                    Overlaps(map.Inside, map.Count, other.Inside, other.Count))
                {
                    return $"rootless {kind} map entries overlap";
                }
            }
        }

        return callerEntries == 1 ? null : $"rootless {kind} maps must map the caller's id exactly once";
    }

    private static bool Overlaps(uint first, uint firstCount, uint second, uint secondCount) =>
        first < (ulong)second + secondCount && second < (ulong)first + firstCount;
}
