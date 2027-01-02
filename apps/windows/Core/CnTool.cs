using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace ClashNext.Windows;

public static class CnTool
{
    public const string LossyRefusal = "profile cannot be converted without loss";
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    public sealed record Composition(string Revision, JsonObject Effective, string? TunBlock);

    // Only cn interprets the source format, inheritance and defaults. Never return the private profile.
    public static async Task<Composition> Compose(string path, string format, byte[] settings)
    {
        var response = await ToolInput(settings, "profile", "runtime", "--profile", path,
            "--format", format, "--settings-stdin");
        if ((string?)response["status"] != "ok" || (int?)response["format"] is not (0 or 1 or 2) ||
            response["effective"] is not JsonObject effective || (string?)response["profile"] is not string text ||
            StrictUtf8.GetByteCount(text) is < 1 or > 8388608) throw new InvalidDataException();
        var revision = Convert.ToHexString(SHA256.HashData(StrictUtf8.GetBytes(text))).ToLowerInvariant();
        response.Remove("effective");
        return new(revision, effective, RouteBlock(effective));
    }

    private static readonly (string Key, string Label)[] RouteRequirements =
        [("tun.auto-route", "自动路由"), ("tun.auto-detect-interface", "自动检测接口"), ("tun.strict-route", "严格路由")];

    private static string? RouteBlock(JsonObject effective)
    {
        foreach (var (key, label) in RouteRequirements)
        {
            if ((bool?)effective[key] is not bool enabled) throw new InvalidDataException();
            if (!enabled) return $"无法启用增强模式（TUN）：{label}（{key}）已关闭。请在本机覆写中选择“开启”，或将订阅中的此项设为 true 后恢复跟随。";
        }
        return null;
    }

    // Stderr may name local paths. Only whether it carries the fixed refusal text leaves this method.
    // The text is fixed by docs/CLIENT-CONTRACT.md.
    private static async Task<bool> RefusedAsLossy(Stream errors, CancellationToken token)
    {
        var kept = new byte[4096]; var buffer = new byte[4096]; int used = 0, count;
        while ((count = await errors.ReadAsync(buffer, token)) > 0)
        {
            int take = Math.Min(count, kept.Length - used);
            Buffer.BlockCopy(buffer, 0, kept, used, take); used += take;
        }
        return System.Text.Encoding.ASCII.GetString(kept, 0, used)
            .Contains(LossyRefusal, StringComparison.Ordinal);
    }

    public static Task<JsonObject> ToolInput(byte[]? input, params string[] arguments) =>
        ToolInput(input, arguments, CancellationToken.None);

    internal static async Task<JsonObject> ToolInput(byte[]? input, string[] arguments, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "cn.exe"))
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = input != null,
          RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in arguments) start.ArgumentList.Add(arg);
        using var child = Process.Start(start) ?? throw new IOException();
        var seconds = arguments is ["module", "library", .., "--allow-remote"] ? 45 : 15;
        using var timeout = cancellation.CanBeCanceled ? CancellationTokenSource.CreateLinkedTokenSource(cancellation) : new CancellationTokenSource();
        timeout.CancelAfter(TimeSpan.FromSeconds(seconds));
        var errors = RefusedAsLossy(child.StandardError.BaseStream, timeout.Token);
        try
        {
            if (input != null)
            {
                await child.StandardInput.BaseStream.WriteAsync(input, timeout.Token);
                child.StandardInput.Close();
            }
            using var output = new MemoryStream(); var buffer = new byte[8192]; int count;
            while ((count = await child.StandardOutput.BaseStream.ReadAsync(buffer, timeout.Token)) > 0)
            {
                // Confirmed renders can contain a JSON-escaped 8 MiB document plus metadata.
                int limit = arguments is ["profile", "runtime", ..] or ["sub", "render", .., "--expect-revision", _] ? 52 : 8;
                if (output.Length + count > limit * 1024 * 1024) throw new InvalidDataException();
                output.Write(buffer, 0, count);
            }
            await child.WaitForExitAsync(timeout.Token); bool lossy = await errors;
            if (child.ExitCode != 0) throw lossy ? new InvalidDataException(LossyRefusal) : new InvalidDataException();
            output.Position = 0;
            return JsonNode.Parse(output) as JsonObject ?? throw new InvalidDataException();
        }
        finally { if (!child.HasExited) child.Kill(true); }
    }
}
