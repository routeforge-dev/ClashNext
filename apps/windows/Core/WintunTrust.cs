using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;

namespace ClashNext.Windows;

internal static class WintunTrust
{
    // WINTRUST_FILE_INFO and WINTRUST_DATA, x64. Never show trust UI or fetch URLs.
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustFile { public uint Size; public nint Path, File, Subject; }
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public nint Policy, Client;
        public uint Ui, Revocation, Choice;
        public nint File;
        public uint StateAction;
        public nint State, Url;
        public uint Flags, UiContext;
        public nint Settings;
    }
    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WinVerifyTrust(nint window, ref Guid action, ref TrustData data);

    private static void VerifyPublisher(string path)
    {
        var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
        var file = new TrustFile { Size = (uint)Marshal.SizeOf<TrustFile>(), Path = Marshal.StringToHGlobalUni(path) };
        var data = new TrustData { Size = (uint)Marshal.SizeOf<TrustData>(), Ui = 2, Choice = 1,
            File = Marshal.AllocHGlobal((int)file.Size), Flags = 0x1000 };
        try
        {
            Marshal.StructureToPtr(file, data.File, false);
            if (WinVerifyTrust(-1, ref action, ref data) != 0) throw new CryptographicException();
            using var signed = X509Certificate.CreateFromSignedFile(path);
            using var cert = new X509Certificate2(signed);
            if (cert.GetNameInfo(X509NameType.SimpleName, false) != "WireGuard LLC") throw new CryptographicException();
        }
        finally { Marshal.FreeHGlobal(data.File); Marshal.FreeHGlobal(file.Path); }
    }

    internal static FileStream Open()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) throw new UnauthorizedAccessException();
        var path = Path.Combine(Environment.SystemDirectory, "wintun.dll");
        var pinPath = Path.Combine(Environment.SystemDirectory, "ClashNext-Wintun.sha256");
        if (((File.GetAttributes(path) | File.GetAttributes(pinPath)) & FileAttributes.ReparsePoint) != 0)
            throw new CryptographicException();
        var locked = File.OpenRead(path);
        try
        {
            var pin = File.ReadAllText(pinPath).Trim();
            if (!string.Equals(pin, Convert.ToHexString(SHA256.HashData(locked)), StringComparison.OrdinalIgnoreCase))
                throw new CryptographicException();
            VerifyPublisher(path);
            return locked;
        }
        catch { locked.Dispose(); throw; }
    }
}
