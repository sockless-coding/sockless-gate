using System.Security.Cryptography;

namespace Sockless.Gate.Features.Statistics;

/// <param name="File">Identifies the file the lines came from.</param>
/// <param name="Offset">Where to continue reading next time.</param>
public sealed record LogChunk(string File, long Offset, IReadOnlyList<ReadOnlyMemory<byte>> Lines, bool More);

/// <summary>
/// Follows Traefik's access log across rotation, where access.log becomes access.log.1. A file is recognised by its
/// first line, which contains a timestamp and so is unique.
/// </summary>
public static class AccessLogFile
{
    private const int MaxFirstLine = 64 * 1024;

    public static LogChunk? Read(string path, string? lastFile, long lastOffset, int maxBytes = 4 * 1024 * 1024)
    {
        var rotated = path + ".1";
        var current = Identify(path);

        if (lastFile is not null && lastFile == current)
            return ReadFrom(path, current, lastOffset, maxBytes);

        // Finish the rotated file first. If it isn't the one we were reading, we missed a rotation or never started,
        // and all of it is new.
        if (Identify(rotated) is { } old)
        {
            var chunk = ReadFrom(rotated, old, old == lastFile ? lastOffset : 0, maxBytes);
            if (chunk is { Lines.Count: > 0 } or { More: true } || current is null)
                return chunk is null ? null : chunk with { More = chunk.More || current is not null };
        }

        return current is null ? null : ReadFrom(path, current, 0, maxBytes);
    }

    private static LogChunk? ReadFrom(string path, string file, long offset, int maxBytes)
    {
        using var stream = Open(path);
        if (stream is null)
            return null;

        offset = Math.Min(offset, stream.Length);
        stream.Position = offset;
        var buffer = new byte[(int)Math.Min(maxBytes, stream.Length - offset)];
        var read = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
        var data = buffer.AsMemory(0, read);

        // The last line may still be being written. A "line" that fills the whole buffer is garbage and is skipped.
        var end = data.Span.LastIndexOf((byte)'\n') + 1;
        if (end == 0)
            return new(file, read == maxBytes ? offset + read : offset, [], More: read == maxBytes);

        var lines = new List<ReadOnlyMemory<byte>>();
        for (var start = 0; start < end;)
        {
            var length = data.Span[start..end].IndexOf((byte)'\n');
            if (length > 0)
                lines.Add(data.Slice(start, length));
            start += length + 1;
        }

        return new(file, offset + end, lines, More: read == maxBytes);
    }

    /// <summary>Null when the file is missing, or has no complete line yet.</summary>
    private static string? Identify(string path)
    {
        using var stream = Open(path);
        if (stream is null)
            return null;
        var buffer = new byte[MaxFirstLine];
        var read = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
        var end = buffer.AsSpan(0, read).IndexOf((byte)'\n');
        return end < 0 && read < buffer.Length ? null : Convert.ToHexStringLower(SHA256.HashData(buffer.AsSpan(0, end < 0 ? read : end)));
    }

    private static FileStream? Open(string path)
    {
        try { return new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return null; }
    }
}
