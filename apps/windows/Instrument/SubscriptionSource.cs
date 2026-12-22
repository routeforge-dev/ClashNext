using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace ClashNext.Instrument;

// The small, current-user protected index is the commit point. Profile bytes live in
// immutable private files; a crash can leave an orphan but cannot rotate the checkpoint.
internal sealed class SubscriptionSource
{
    internal sealed record Copy(Guid Id, string Hash);
    internal sealed record Allowance(ulong? Upload, ulong? Download, ulong? Total, ulong? Expire);
    internal enum Result { New, Interrupted, Valid, Network, Invalid }
    internal sealed record State(int Number, string Address, string Extension,
        bool Automatic = false, DateTimeOffset? Attempt = null, DateTimeOffset? Success = null,
        Result Health = Result.New, Allowance? Usage = null, Copy? Candidate = null, Copy? Confirmed = null,
        Copy? Applied = null, bool StartFailed = false)
    {
        public override string ToString() => $"订阅 {Number} · {Extension}";
        internal bool Keeps(Copy copy) => copy == Candidate || copy == Confirmed || copy == Applied;
    }

    private readonly string folder;
    private readonly byte[] entropy;
    private string Index => Path.Combine(folder, "source.dpapi");
    private byte[]? fingerprint;
    internal State Current { get; private set; }
    internal Uri Url { get; }
    internal bool SessionOnly { get; private set; }
    internal string? Warning { get; set; }
    internal string FileFor(Copy version) => Path.Combine(folder, $"{version.Id:N}.{Current.Extension}");

    // Keep this share through review or checkpoint publication. A replaced file cannot
    // be mistaken for what was inspected, even if its filename is unchanged.
    internal async Task<FileStream> OpenVerified(Copy version)
    {
        RequireCurrent();
        var path = FileFor(version);
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException();
        var file = File.OpenRead(path);
        try
        {
            if (file.Length is < 1 or > 8388608 || Convert.ToHexString(await SHA256.HashDataAsync(file)) != version.Hash)
                throw new InvalidDataException();
            return file;
        }
        catch { file.Dispose(); throw; }
    }

    internal static Uri Parse(string text)
    {
        if (Encoding.UTF8.GetByteCount(text) is < 1 or > 8192 || text.Contains('#') || text.Contains('\\') ||
            !text.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
            !Uri.TryCreate(text, UriKind.Absolute, out var uri) || !uri.IsWellFormedOriginalString() ||
            uri.Scheme != Uri.UriSchemeHttps || uri.Host.Length == 0 || uri.UserInfo.Length != 0) throw new InvalidDataException();
        var authority = text.AsSpan(8);
        int end = authority.IndexOfAny('/', '?');
        if ((end < 0 ? authority : authority[..end]).Contains('@')) throw new InvalidDataException();
        return uri;
    }

    private SubscriptionSource(string folder, Guid id, State state)
    {
        this.folder = folder;
        entropy = id.ToByteArray();
        Url = Parse(state.Address);
        if (state.Extension is not ("yaml" or "conf" or "json") || state.Number < 1) throw new InvalidDataException();
        Current = state;
    }

    internal static SubscriptionSource Create(string root, string cache, State state)
    {
        var id = Guid.NewGuid();
        var source = new SubscriptionSource(Path.Combine(root, id.ToString("N")), id, state);
        try { source.Save(state); }
        catch (CryptographicException)
        {
            // No address or consent is written in the clear, even temporarily.
            Directory.CreateDirectory(cache);
            source = new SubscriptionSource(cache, id, state) { SessionOnly = true };
        }
        return source;
    }

    private static byte[] ReadIndex(string path)
    {
        using var stream = File.OpenRead(path);
        if (stream.Length is < 1 or > 131072) throw new InvalidDataException();
        var bytes = new byte[(int)stream.Length];
        stream.ReadExactly(bytes);
        return bytes;
    }

    internal static SubscriptionSource Load(string folder, Guid id)
    {
        if ((File.GetAttributes(folder) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException();
        var bytes = ReadIndex(Path.Combine(folder, "source.dpapi"));
        var data = ProtectedData.Unprotect(bytes, id.ToByteArray(), DataProtectionScope.CurrentUser);
        var state = JsonSerializer.Deserialize<State>(data) ?? throw new InvalidDataException();
        var source = new SubscriptionSource(folder, id, state) { fingerprint = SHA256.HashData(bytes) };
        foreach (var file in Directory.EnumerateFiles(folder, "*." + state.Extension))
            if (Guid.TryParseExact(Path.GetFileNameWithoutExtension(file), "N", out var key) &&
                key != state.Applied?.Id && key != state.Confirmed?.Id && key != state.Candidate?.Id) Release(file);
        return source;
    }

    internal void RequireCurrent()
    {
        if (SessionOnly) return;
        if ((File.GetAttributes(folder) & FileAttributes.ReparsePoint) != 0 ||
            fingerprint == null || !SHA256.HashData(ReadIndex(Index)).AsSpan().SequenceEqual(fingerprint))
            throw new InvalidDataException();
    }

    internal void Save(State next)
    {
        if (!SessionOnly)
        {
            var bytes = ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(next), entropy, DataProtectionScope.CurrentUser);
            if (fingerprint == null)
            {
                if ((Directory.CreateDirectory(folder).Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException();
            }
            else RequireCurrent();
            var temporary = Path.Combine(folder, Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    file.Write(bytes);
                    file.Flush(true);
                }
                File.Move(temporary, Index, fingerprint != null);
                fingerprint = SHA256.HashData(bytes);
            }
            finally { Release(temporary); }
        }
        var previous = Current;
        Current = next;
        Warning = null;
        if (previous.Candidate is { } pending && !next.Keeps(pending)) Release(FileFor(pending));
        if (previous.Confirmed is { } confirmed && !next.Keeps(confirmed)) Release(FileFor(confirmed));
        if (previous.Applied is { } applied && applied != previous.Confirmed && !next.Keeps(applied)) Release(FileFor(applied));
    }

    internal void Remove()
    {
        if (!SessionOnly)
        {
            RequireCurrent();
            File.Delete(Index);
            CollectRemoved(folder);
            return;
        }
        if (Current.Candidate is { } pending) Release(FileFor(pending));
        if (Current.Confirmed is { } confirmed) Release(FileFor(confirmed));
        if (Current.Applied is { } applied && applied != Current.Confirmed) Release(FileFor(applied));
    }

    // A locked file or an interrupted removal can outlive the protected index.
    internal static void CollectRemoved(string folder)
    {
        try
        {
            if ((File.GetAttributes(folder) & FileAttributes.ReparsePoint) != 0) return;
            // File.Exists also reports false on an access error. Only clean up on confirmed absence.
            try { File.GetAttributes(Path.Combine(folder, "source.dpapi")); return; }
            catch (FileNotFoundException) { }
            foreach (var path in Directory.EnumerateFiles(folder))
                if (Guid.TryParseExact(Path.GetFileNameWithoutExtension(path), "N", out _) &&
                    Path.GetExtension(path) is ".yaml" or ".conf" or ".json" or ".tmp") Release(path);
            Directory.Delete(folder);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    internal static void Release(string path)
    {
        try { File.Delete(path); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
