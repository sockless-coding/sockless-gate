using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Sockless.Gate.Common;

/// <param name="Running">The version in use, or "none" for the hand-written files alone.</param>
/// <param name="Refused">The version that didn't work, after which the one before was put back. Empty when there is none.</param>
/// <param name="Request">The last restart that was carried out.</param>
public sealed record ServiceStatus(string Running, string Refused, string Request, bool Busy, DateTimeOffset Since, string Message);

/// <summary>
/// Hands settings to another container, where a script in deploy/ watches for them. It needs no Docker access: Gate
/// writes files to a volume the script can only read, and the script reports in one that Gate can only read. The script
/// knows two actions, apply and restart, and goes back to the last working version when one fails.
/// </summary>
public sealed partial class ServiceSettings(string settingsPath, string statusPath)
{
    public const string Traefik = "traefik";
    public const string CrowdSec = "crowdsec";
    public const string None = "none";
    private const string WantedFile = "wanted";

    private readonly SemaphoreSlim _oneAtATime = new(1);

    /// <summary>False for an installation whose compose.yaml doesn't have the volumes yet.</summary>
    public bool IsAvailable => settingsPath != "" && Directory.Exists(settingsPath);

    /// <summary>Makes these files the wanted version. No files means the hand-written ones alone. Does nothing without a change.</summary>
    public async Task<bool> PublishAsync(IReadOnlyDictionary<string, string> files, CancellationToken ct)
    {
        await _oneAtATime.WaitAsync(ct);
        try
        {
            var version = VersionOf(files);
            var (wanted, request) = await ReadWantedAsync(ct);
            var folder = Path.Combine(settingsPath, version);
            if (version != None && !Directory.Exists(folder))
            {
                var unfinished = $"{folder}.tmp";
                if (Directory.Exists(unfinished))
                    Directory.Delete(unfinished, recursive: true);
                Directory.CreateDirectory(unfinished);
                foreach (var (name, content) in files)
                    await WriteAsync(Path.Combine(unfinished, name), content, ct);
                Directory.Move(unfinished, folder);
            }

            var changed = version != wanted;
            if (changed)
                await WriteWantedAsync(version, request, ct);

            // The running version is what the script goes back to, so it stays until the new one works.
            if (Read() is { Busy: false } status)
                foreach (var old in Directory.EnumerateDirectories(settingsPath).Where(d => Path.GetFileName(d) is var name && name != version && name != status.Running && VersionPattern().IsMatch(name)))
                    Directory.Delete(old, recursive: true);
            return changed;
        }
        finally
        {
            _oneAtATime.Release();
        }
    }

    /// <summary>Asks for a restart, which also tries a refused version again. Returns its number.</summary>
    public async Task<string> RequestRestartAsync(CancellationToken ct)
    {
        await _oneAtATime.WaitAsync(ct);
        try
        {
            var request = Guid.NewGuid().ToString("N");
            await WriteWantedAsync((await ReadWantedAsync(ct)).Version, request, ct);
            return request;
        }
        finally
        {
            _oneAtATime.Release();
        }
    }

    /// <summary>The wanted version, for comparing with the running one.</summary>
    public async Task<string> WantedAsync(CancellationToken ct) => (await ReadWantedAsync(ct)).Version;

    /// <summary>What the script reported, or null when it never did.</summary>
    public ServiceStatus? Read()
    {
        try
        {
            var values = File.ReadAllLines(Path.Combine(statusPath, "status")).Select(l => l.Split('=', 2)).Where(p => p.Length == 2)
                .GroupBy(p => p[0]).ToDictionary(g => g.Key, g => g.Last()[1]);
            string Value(string key) => values.GetValueOrDefault(key, "");
            return new(Value("version"), Value("failed"), Value("request"), Value("state") != "running",
                DateTimeOffset.FromUnixTimeSeconds(long.TryParse(Value("since"), out var since) ? since : 0), Value("message"));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>Recent error lines the script picked out of the log, without colour codes, oldest first.</summary>
    public string[] ReadErrors()
    {
        try
        {
            return [.. File.ReadAllLines(Path.Combine(statusPath, "errors.log")).Select(l => ColourPattern().Replace(l, "").Trim()).Where(l => l != "")];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return [];
        }
    }

    internal static string VersionOf(IReadOnlyDictionary<string, string> files)
    {
        if (files.Count == 0)
            return None;
        var all = new StringBuilder();
        foreach (var (name, content) in files.OrderBy(f => f.Key, StringComparer.Ordinal))
            all.Append(name).Append('\0').Append(content.Length).Append('\0').Append(content);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(all.ToString())))[..32];
    }

    private async Task<(string Version, string Request)> ReadWantedAsync(CancellationToken ct)
    {
        var path = Path.Combine(settingsPath, WantedFile);
        return File.Exists(path) && (await File.ReadAllTextAsync(path, ct)).Trim().Split(' ') is [var version, var request] ? (version, request) : (None, "0");
    }

    private async Task WriteWantedAsync(string version, string request, CancellationToken ct)
    {
        var path = Path.Combine(settingsPath, WantedFile);
        File.Delete($"{path}.tmp");
        await WriteAsync($"{path}.tmp", $"{version} {request}\n", ct);
        File.Move($"{path}.tmp", path, overwrite: true);
    }

    private static async Task WriteAsync(string path, string content, CancellationToken ct)
    {
        var create = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
            create.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite; // the script runs as root
        await using var writer = new StreamWriter(path, create);
        await writer.WriteAsync(content.AsMemory(), ct);
    }

    [GeneratedRegex(@"^[0-9a-f]{32}(\.tmp)?\z")]
    private static partial Regex VersionPattern();

    [GeneratedRegex(@"\x1b\[[0-9;]*m")]
    private static partial Regex ColourPattern();
}
