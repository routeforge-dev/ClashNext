using System;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace ClashNext.Instrument;

// cn may write the profile, its sidecar, a backup and a conflict copy even before
// the user sees a dialog. Give each invocation its own private working set.
internal sealed class SyncSlot : IDisposable
{
    internal sealed record Version(string Directory, string? Hash, string? StateHash, string? PreviousHash)
    {
        public string Profile => Path.Combine(Directory, "profile.yaml");
        public string State => Profile + ".sync.json";
        public string Previous => Path.Combine(Directory, "previous.yaml");
    }

    private readonly string root, pointer, stage;
    internal Version? Published { get; private set; }
    internal Version Baseline { get; }
    internal string Profile => Path.Combine(stage, "profile.yaml");
    private string State => Profile + ".sync.json";
    private string Previous => Path.Combine(stage, "previous.yaml");

    private static void CheckDirectory(string path)
    {
        if ((File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
            throw new InvalidDataException();
    }

    private static bool Present(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                throw new InvalidDataException();
            return true;
        }
        catch (FileNotFoundException) { return false; }
    }

    internal static string Hash(string path, int limit = 8388608)
    {
        using var stream = File.OpenRead(path);
        if (stream.Length < 1 || stream.Length > limit) throw new InvalidDataException();
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    private static Version Read(string directory)
    {
        CheckDirectory(directory);
        var profile = Path.Combine(directory, "profile.yaml");
        var state = profile + ".sync.json";
        var previous = Path.Combine(directory, "previous.yaml");
        return new(directory, Present(profile) ? Hash(profile) : null, Present(state) ? Hash(state, 65536) : null,
            Present(previous) ? Hash(previous) : null);
    }

    private Version Active()
    {
        CheckDirectory(root);
        // Older clients kept the pair directly under the target digest.
        if (!Present(pointer)) return Read(root);
        if (new FileInfo(pointer).Length != 32 || !Guid.TryParseExact(File.ReadAllText(pointer), "N", out var id))
            throw new InvalidDataException();
        var version = Read(Path.Combine(root, id.ToString("N")));
        if (version.Hash == null || version.StateHash == null) throw new InvalidDataException();
        return version;
    }

    internal SyncSlot(string parent, string target)
    {
        CheckDirectory(Directory.CreateDirectory(parent).FullName);
        CheckDirectory(Directory.CreateDirectory(Path.Combine(parent, "Sync")).FullName);
        root = Path.Combine(parent, "Sync", target);
        CheckDirectory(Directory.CreateDirectory(root).FullName);
        pointer = Path.Combine(root, "active");
        Baseline = Active();
        stage = Path.Combine(root, Guid.NewGuid().ToString("N"));
        CheckDirectory(Directory.CreateDirectory(stage).FullName);
    }

    internal void Prepare(string operation, string? selected, string? reviewed)
    {
        if (operation == "compare") return; // Authenticate into an empty slot, never bypass a conflict for adoption.
        if (Baseline.StateHash != null) File.Copy(Baseline.State, State);
        if (operation == "undo")
        {
            if (Baseline.PreviousHash == null || Baseline.StateHash == null || selected != null && reviewed != Baseline.Hash)
                throw new InvalidOperationException();
            File.Copy(Baseline.Previous, Profile);
            if (Hash(Profile) != Baseline.PreviousHash) throw new InvalidDataException();
        }
        else if (selected != null || Baseline.Hash != null)
        {
            File.Copy(selected ?? Baseline.Profile, Profile);
            if (Hash(Profile) != (reviewed ?? Baseline.Hash)) throw new InvalidDataException();
        }
        if (Baseline.StateHash != null && Hash(State, 65536) != Baseline.StateHash) throw new InvalidDataException();
    }

    internal Version Candidate(string operation)
    {
        var result = Read(stage);
        if (result.Hash == null || result.StateHash == null || result.PreviousHash != null) throw new InvalidDataException();
        if (operation == "undo")
        {
            // Keep the downloaded ETag and its hash. The restored bytes are a new local edit.
            if (result.Hash != Baseline.PreviousHash || result.StateHash != Baseline.StateHash) throw new InvalidDataException();
        }
        else if (!string.Equals((string?)JsonNode.Parse(File.ReadAllBytes(State))?["local_sha256"], result.Hash,
            StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException();
        return result;
    }

    internal void RequireCurrent()
    {
        if (Active() != Baseline) throw new InvalidDataException();
    }

    internal void Publish(Version candidate, string operation, string? selected, string? reviewed)
    {
        if (Published != null || operation is not ("pull" or "push" or "undo") || Read(stage) != candidate) throw new InvalidDataException();
        string? previous = null, expected = null;
        if (operation == "pull" && (reviewed ?? Baseline.Hash) is string old && candidate.Hash != old)
            (previous, expected) = (selected ?? Baseline.Profile, old);
        else if (operation != "undo" && candidate.Hash == Baseline.Hash && Baseline.PreviousHash != null)
            (previous, expected) = (Baseline.Previous, Baseline.PreviousHash);
        if (previous != null)
        {
            File.Copy(previous, Previous);
            if (Hash(Previous) != expected) throw new InvalidDataException();
        }
        File.Delete(Profile + ".bak");
        var next = Path.Combine(stage, "next");
        File.WriteAllText(next, Path.GetFileName(stage));
        RequireCurrent();
        // The WinUI process holds an exclusive per-user instance lock. Publish all
        // three files by moving just one pointer, never by replacing them in turn.
        File.Move(next, pointer, Baseline.Directory != root);
        Published = candidate with { PreviousHash = expected };
    }

    public void Dispose()
    {
        // Leave legacy files alone; only remove generations created by this client.
        var unused = Published != null ? Baseline.Directory : stage;
        if (unused == root) return;
        try { Directory.Delete(unused, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
