using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace ClashNext.Windows;

public sealed record ProxyOptions(int Flags, string? Server);
public interface IProxyOptions
{
    ProxyOptions Read();
    void Write(ProxyOptions options);
    void Notify();
}

public sealed class ProxyLease : IDisposable
{
    private sealed record Journal(ProxyOptions Before, ProxyOptions Installed);
    private readonly string journal;
    private readonly IProxyOptions settings;
    private readonly FileStream ownership;
    private FileStream? liveJournal;

    // File.Exists also returns false on access errors. Poll without throwing for a missing journal.
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFileAttributes(string path);
    private static bool JournalPending(string path) => GetFileAttributes(path) != uint.MaxValue ||
        Marshal.GetLastPInvokeError() is not (2 or 3); // ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND
    public static bool Pending(string directory) => JournalPending(Path.Combine(directory, "lease.dpapi"));

    public ProxyLease(string directory, IProxyOptions settings)
    {
        this.settings = settings;
        Directory.CreateDirectory(directory);
        ownership = new(Path.Combine(directory, "owner"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        journal = Path.Combine(directory, "lease.dpapi");
    }
    public void Enable(IPEndPoint listener)
    {
        if (!listener.Address.Equals(IPAddress.Loopback) || listener.Port == 0 || JournalPending(journal))
            throw new InvalidOperationException();
        var state = new Journal(settings.Read(), new(3, listener.ToString())); // DIRECT | PROXY
        var data = ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(state), null, DataProtectionScope.CurrentUser);
        using (var file = new FileStream(journal + ".tmp", FileMode.Create, FileAccess.Write, FileShare.None))
        {
            file.Write(data); file.Flush(true);
        }
        File.Move(journal + ".tmp", journal);
        if (settings.Read() != state.Before)
        {
            File.Delete(journal); // No settings were written by this owner.
            throw new InvalidOperationException();
        }
        // Do not let an active lease lose its recovery record and then report a no-op restore.
        liveJournal = File.OpenRead(journal);
        settings.Write(state.Installed);
        if (settings.Read() != state.Installed) throw new IOException();
        settings.Notify();
    }
    public void Restore()
    {
        if (!JournalPending(journal)) return;
        var bytes = ProtectedData.Unprotect(File.ReadAllBytes(journal), null, DataProtectionScope.CurrentUser);
        var state = JsonSerializer.Deserialize<Journal>(bytes) ?? throw new InvalidDataException();
        var current = settings.Read();
        if (current != state.Before)
        {
            // Another application or the user may have changed the pair. Preserve that configuration.
            if (current != state.Installed) throw new InvalidOperationException("ownership_conflict");
            settings.Write(state.Before);
            if (settings.Read() != state.Before) throw new IOException();
        }
        settings.Notify();
        // A settings-change handler may have installed a different proxy during notification.
        if (settings.Read() != state.Before) throw new InvalidOperationException("ownership_conflict");
        liveJournal?.Dispose(); liveJournal = null;
        File.Delete(journal);
    }
    public void Dispose()
    {
        liveJournal?.Dispose();
        ownership.Dispose();
    }
}
