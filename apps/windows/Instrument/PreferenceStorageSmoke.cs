using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private async Task ExerciseRemotePreferences(string theme, string commit, string output,
        DnsOverrides sender, DnsOverrides local, CheckBox mode, CheckBox v6)
    {
        static void Check(bool ok, string reason)
        {
            if (!ok) throw new Exception("preference-remote: " + reason);
        }
        const string account = "fixtureAccount", secret = "fixtureService", password = "fixturePreferences";
        const string name = "private-preferences.cns";
        static Task<bool> Accept() => Task.FromResult(true);
        static Task<bool> Reject() => throw new Exception("Unexpected preference confirmation");
        static bool Private(string text) => !text.Contains(account) && !text.Contains(secret) &&
            !text.Contains(password) && !text.Contains(name);
        void SetLocal(DnsOverrides settings)
        {
            File.WriteAllBytes(DnsFile, settings.Encode());
            LoadDns();
            PaintControls();
        }
        void Fill(bool s3)
        {
            if (s3) AccessId.Password = account;
            StorageSecret.Password = secret;
            VaultPassword.Password = password;
        }
        void Cleared() => Check(AccessId.Password == "" && StorageSecret.Password == "" && VaultPassword.Password == "" &&
            Private(SyncReport.Text) && retrySync == null && SyncRetry.Visibility == Visibility.Collapsed, "retained authorization or retry");

        // Only cn.exe in this exercise receives the ephemeral loopback root.
        // Neither WinUI nor the operating system installs a trust anchor.
        var now = DateTimeOffset.UtcNow;
        using var issuerKey = RSA.Create(2048);
        var issuer = new CertificateRequest("CN=Preference Test Root", issuerKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        issuer.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        issuer.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var root = issuer.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using var leafKey = RSA.Create(2048);
        var leaf = new CertificateRequest("CN=localhost", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        leaf.CertificateExtensions.Add(names.Build());
        leaf.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leaf.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        using var issued = leaf.Create(root, now.AddHours(-1), now.AddHours(1), new byte[] { 1 });
        using var pair = issued.CopyWithPrivateKey(leafKey);
        // Schannel needs a key container for the server handshake.
        using var serverCertificate = new X509Certificate2(pair.Export(X509ContentType.Pfx));
        string ca = Path.Combine(smokeDirectory, "preference-test-root.der");
        await File.WriteAllBytesAsync(ca, root.RawData);
        await ActivateReading(PreferenceStorageToggle);
        Check(remotePreferences && ProfileActions.Visibility == Visibility.Collapsed && PreferenceActions.Visibility == Visibility.Visible &&
            mode.IsChecked == true && v6.IsChecked == false, "storage mode did not preserve selection");
        try
        {
            foreach (bool s3 in new[] { false, true })
            {
                using var listener = new TcpListener(IPAddress.Loopback, 0);
                listener.Start();
                using var stop = new CancellationTokenSource();
                string origin = "https://" + listener.LocalEndpoint;
                string prefix = s3 ? "/cn-test/" : "/";
                int revision = 0, puts = 0, requests = 0, denyGet = 0, denyPut = 0, denyReadback = 0;
                var serve = Task.Run(async () =>
                {
                    byte[] stored = [];
                    try
                    {
                        while (true)
                        {
                            using var peer = await listener.AcceptTcpClientAsync(stop.Token);
                            using var tls = new SslStream(peer.GetStream());
                            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = serverCertificate }, stop.Token);
                            tls.ReadTimeout = tls.WriteTimeout = 5000;
                            using var stream = new BufferedStream(tls);
                            var header = new StringBuilder();
                            while (header.Length < 16384)
                            {
                                int b = stream.ReadByte();
                                if (b < 0) throw new EndOfStreamException();
                                header.Append((char)b);
                                if (b == '\n' && header.Length >= 4 && header[^4] == '\r' && header[^3] == '\n' && header[^2] == '\r') break;
                            }
                            Interlocked.Increment(ref requests);
                            var lines = header.ToString().Split("\r\n");
                            string auth = s3 ? "AWS4-HMAC-SHA256 " : "Basic ";
                            Check(lines.Any(line => line.StartsWith("Authorization: " + auth)) &&
                                lines[0].EndsWith($" {prefix}{name} HTTP/1.1"), "incorrect account scheme or object");
                            bool put = lines[0].StartsWith("PUT ");
                            int status;
                            if (put)
                            {
                                int length = int.Parse(lines.Single(line => line.StartsWith("Content-Length: ")).Split(':')[1]);
                                Check(length is > 61 and <= 512, "preference size");
                                var body = new byte[length];
                                stream.ReadExactly(body);
                                Check(Encoding.ASCII.GetString(body, 0, 4) == "CNS1", "unencrypted object");
                                string required = revision == 0 ? "If-None-Match: *" : $"If-Match: \"v{revision}\"";
                                Check(lines.Contains(required, StringComparer.OrdinalIgnoreCase), "missing conditional write");
                                if (Interlocked.Exchange(ref denyPut, 0) != 0) status = 403;
                                else
                                {
                                    stored = body;
                                    Interlocked.Increment(ref puts);
                                    Interlocked.Increment(ref revision);
                                    if (Interlocked.Exchange(ref denyReadback, 0) != 0) Interlocked.Exchange(ref denyGet, 1);
                                    status = 200;
                                }
                            }
                            else
                            {
                                Check(lines[0].StartsWith("GET "), "unexpected request");
                                status = Interlocked.Exchange(ref denyGet, 0) != 0 ? 401 : stored.Length == 0 ? 404 : 200;
                            }
                            string tag = status == 200 ? $"ETag: \"v{revision}\"\r\n" : "";
                            int count = !put && status == 200 ? stored.Length : 0;
                            stream.Write(Encoding.ASCII.GetBytes($"HTTP/1.1 {status} Storage\r\n{tag}Content-Length: {count}\r\nConnection: close\r\n\r\n"));
                            if (count > 0) stream.Write(stored);
                            stream.Flush();
                        }
                    }
                    catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
                });
                try
                {
                    SyncProvider.SelectedIndex = s3 ? 1 : 0;
                    SyncTarget.Text = s3 ? origin : origin + "/original.cns";
                    if (s3)
                    {
                        SyncRegion.Text = "test-1";
                        SyncBucket.Text = "cn-test";
                        SyncKey.Text = "original.cns";
                        PathStyle.IsChecked = true;
                    }
                    else DavUser.Text = account;
                    string target = s3 ? name : origin + "/" + name;
                    PreferenceObject.Text = s3 ? SyncKey.Text : SyncTarget.Text;
                    Fill(s3);
                    await RemotePreferences(true, _ => throw new Exception("Profile target was reused"), Reject);
                    Cleared();
                    Fill(s3);
                    PreferenceObject.Text = target;
                    Cleared();
                    Check(Private(SyncDestinationLabel.Text) && SyncDestinationLabel.Text.Contains("127.0.0.1:"), "unredacted destination");
                    async Task<JsonObject> Send(ProcessStartInfo start)
                    {
                        Check(start.ArgumentList.Contains(s3 ? "s3" : "webdav") && !start.ArgumentList.Contains(password) &&
                            !start.ArgumentList.Contains(secret) && (!s3 || !start.ArgumentList.Contains(account)) &&
                            start.Environment["CN_SYNC_PASSWORD"] == password &&
                            start.Environment[s3 ? "AWS_SECRET_ACCESS_KEY" : "CN_WEBDAV_PASSWORD"] == secret &&
                            (!s3 || start.Environment["AWS_ACCESS_KEY_ID"] == account), "credential boundary");
                        start.ArgumentList.Add("--tls-ca-cert");
                        start.ArgumentList.Add(ca);
                        var reply = await SyncResponse(start);
                        Check(!start.Environment.ContainsKey("CN_SYNC_PASSWORD") && !start.Environment.ContainsKey("AWS_SECRET_ACCESS_KEY") &&
                            !start.Environment.ContainsKey("CN_WEBDAV_PASSWORD") && !start.Environment.ContainsKey("AWS_ACCESS_KEY_ID"), "retained child secrets");
                        return reply;
                    }
                    async Task Run(bool push, Func<Task<bool>> review)
                    {
                        Fill(s3);
                        await RemotePreferences(push, Send, review);
                        Cleared();
                        Check(!runtime.Running && !guard.Active, "connected during preference transfer");
                    }
                    SetLocal(sender);
                    await ActivateReading(PreferencePush);
                    Check(SyncReport.Text.Contains("存储凭据") && requests == 0, "button bypassed authorization");
                    await Run(true, () => Task.FromResult(false));
                    Check(puts == 0 && SyncReport.Text.Contains("已取消"), "cancelled push wrote an object");
                    int before = requests;
                    await Run(true, Accept);
                    Check(puts == 1 && SyncReport.Text.Contains("已核对"), "initial push or readback");
                    Check(requests == before + 4, "expected one preview, one recheck, one PUT and one verified readback");
                    await Run(true, Reject);
                    Check(puts == 1 && SyncReport.Text.Contains("一致"), "unchanged push");
                    SetLocal(local);
                    before = requests;
                    await Run(false, () =>
                    {
                        if (s3)
                        {
                            AccessId.Password = "another";
                            Check(AccessId.Password == "another", "account edit did not reach the review");
                            StorageSecret.Password = "replacement";
                            VaultPassword.Password = "replacement";
                        }
                        else DavUser.Text = "another";
                        return Accept();
                    });
                    Check(requests == before + 1 && local.Matches(DnsFile) && previousPreferences == null, "changed account reused approval");
                    if (!s3) DavUser.Text = account;
                    await Run(false, () => { Interlocked.Increment(ref revision); return Accept(); });
                    Check(local.Matches(DnsFile) && previousPreferences == null && SyncReport.Text.Contains("未能确认"), "old ETag adopted");
                    Fill(s3);
                    var review = RemotePreferences(false, Send);
                    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                    while (backupPrompt == null && !review.IsCompleted) await Task.Delay(16, timeout.Token);
                    var dialog = backupPrompt ?? throw new Exception("Missing remote preference dialog");
                    await WaitForLayout(dialog);
                    string text = ((TextBlock)((ScrollViewer)dialog.Content).Content).Text;
                    Check(Private(text) && text.Contains(s3 ? "S3" : "WebDAV") && text.Contains("规则 → 全局") &&
                        dialog.DefaultButton == ContentDialogButton.Close && !text.Contains("IPv6"), "selection or disclosure");
                    await ActivateReading(DialogButton(dialog, "确认拉取") ?? throw new Exception("Missing confirm pull"));
                    await review;
                    Cleared();
                    var adopted = local.WithMode("global");
                    Check(adopted.Matches(DnsFile) && dns.HasSameValues(adopted) && previousPreferences != null &&
                        SelectedMode == "global" && NodeIpv6.SelectedIndex == 1, "pull or local readback");
                    PaintControls();
                    if (s3 == (theme == "dark"))
                    {
                        await WaitForLayout(PreferencePull);
                        ScrollTo(SyncDestinationLabel);
                        await Task.Yield();
                        Surface.UpdateLayout();
                        Check(PreferencePull.ActualHeight >= 44 && PreferencePush.ActualHeight >= 44 &&
                            !PreferenceSelection.IsTextTrimmed && !SyncReport.IsTextTrimmed && Private(SyncReport.Text), "narrow window clipped");
                        await Capture(Surface, "preference-remote", theme, commit, output, AppWindow.Size.Width, AppWindow.Size.Height,
                            (frame, pixels) => SyncDestinationLabel.TransformToVisual(Scroller).TransformPoint(default).Y >= -.5 &&
                                SyncReport.TransformToVisual(Scroller).TransformPoint(default).Y + SyncReport.ActualHeight <= Scroller.ViewportHeight + .5 &&
                                PaintedRows(Surface, PreferencePull, PreferencePull.Background, 32, frame, pixels) &&
                                PaintedRows(Surface, PreferenceSelection, PreferenceSelection.Foreground, 4, frame, pixels));
                    }
                    var history = previousPreferences;
                    Interlocked.Exchange(ref denyGet, 1);
                    await Run(false, Reject);
                    Check(SyncReport.Text.Contains("拒绝访问") && previousPreferences == history, "denial consumed undo");
                    before = requests;
                    await UndoPreferences(Accept);
                    Check(local.Matches(DnsFile) && previousPreferences == null && requests == before, "undo contacted storage");
                    Interlocked.Exchange(ref denyPut, 1);
                    await Run(true, Accept);
                    Check(SyncReport.Text.Contains("拒绝访问") && puts == 1, "denied update retried");
                    Interlocked.Exchange(ref denyReadback, 1);
                    await Run(true, Accept);
                    Check(SyncReport.Text.Contains("拒绝访问") && puts == 2, "unconfirmed update reported success");
                    await Run(true, Reject);
                    Check(puts == 2 && SyncReport.Text.Contains("一致"), "reauthorization wrote twice");
                    Console.WriteLine($"preference-remote/{theme}/{(s3 ? "s3" : "webdav")}: TLS, conditional writes, account and ETag recheck, 401/403, readback and offline undo passed");
                }
                finally { stop.Cancel(); await serve; }
            }
        }
        finally
        {
            File.Delete(ca);
            SyncProvider.SelectedIndex = 0;
            await ActivateReading(PreferenceStorageToggle);
            Check(!remotePreferences && ProfileActions.Visibility == Visibility.Visible, "profile actions not restored");
        }
    }
}
