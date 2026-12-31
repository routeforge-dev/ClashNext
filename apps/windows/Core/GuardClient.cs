using System.Diagnostics;

namespace ClashNext.Windows;

public sealed class GuardClient
{
    public static string StateDirectory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClashNext", "WinInet");
    public static bool Pending => ProxyLease.Pending(StateDirectory);
    private readonly WinInet settings = new();
    private Process? guard;
    private bool verified;
    public bool Active => verified && guard is { HasExited: false };
    public bool RequiresRestore => guard != null || Pending;

    // A live guard is not proof that Windows still points at this session.
    public bool VerifyOwnership(Runtime runtime)
    {
        verified = false;
        if (guard is not { HasExited: false } || !runtime.Running || !Pending) return false;
        var current = settings.Read();
        verified = current.Flags == 3 && current.Server == runtime.Listener;
        return verified;
    }

    private static Process Launch(params string[] args)
    {
        var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "ProxyGuard.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true
        };
        foreach (string value in args) start.ArgumentList.Add(value);
        return Process.Start(start) ?? throw new IOException();
    }
    public async Task Enable(Runtime runtime)
    {
        if (RequiresRestore || !runtime.Running || runtime.TunActive) throw new InvalidOperationException();
        guard = Launch("enable", runtime.Pid.ToString(), runtime.Listener!);
        try
        {
            await guard.StandardInput.WriteLineAsync("authorized");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            if (await guard.StandardOutput.ReadLineAsync(deadline.Token) != "enabled" || !VerifyOwnership(runtime))
                throw new IOException();
        }
        catch { await Restore(); throw; }
    }
    public async Task Restore()
    {
        if (guard == null)
        {
            if (!Pending) return;
            guard = Launch("recover");
        }
        verified = false;
        var child = guard;
        child.StandardInput.Close();
        await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
        guard = null;
        using (child) { if (child.ExitCode != 0 || Pending) throw new IOException(); }
    }
}
