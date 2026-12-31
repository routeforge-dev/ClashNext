using System.Diagnostics;
using System.Net;
using ClashNext.Windows;

try
{
    using var lease = new ProxyLease(GuardClient.StateDirectory, new WinInet());
    // Recovery and a new authorization are separate operations, even after a power loss.
    if (args is ["recover"]) { lease.Restore(); return 0; }
    if (args is not ["enable", var pid, var address] || !Console.IsInputRedirected || GuardClient.Pending) return 2;
    using var runtime = Process.GetProcessById(int.Parse(pid));
    var exited = runtime.WaitForExitAsync();
    if (exited.IsCompleted || Console.ReadLine() != "authorized") return 2;
    try
    {
        lease.Enable(IPEndPoint.Parse(address));
        Console.WriteLine("enabled");
        // Console.In.ReadLineAsync can run synchronously on Windows. Keep the exit watch independent.
        await Task.WhenAny(Task.Run(Console.ReadLine), exited);
    }
    finally { lease.Restore(); }
    return 0;
}
catch { return 1; } // No journal contents, profile paths or system configuration in logs.
