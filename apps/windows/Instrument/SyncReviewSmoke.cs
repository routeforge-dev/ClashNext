using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    // Run the packaged cn.exe against a single conditional object. Both clients
    // use the real profile validation, encryption, CLI sidecars and conflict rules.
    private async Task ExerciseSyncReview(string fixture, string theme, string commit, string output)
    {
        static void Check(bool value, string failure)
        {
            if (!value) throw new Exception("sync-review: " + failure);
        }
        const string access = "fixtureAccess", secret = "fixtureSecret", password = "fixturePassword";
        static bool Private(string value) => !value.Contains("fixtureAccess") && !value.Contains("fixtureSecret") &&
            !value.Contains("fixturePassword") && !value.Contains("private-note") && !value.Contains("private-object");
        static Task<bool> Accept(string summary) => Task.FromResult(true);
        OpenPage(3);
        PaintControls();
        Check(SyncFields.IsEnabled && SyncCompare.IsEnabled && SyncUndo.IsEnabled && SyncFields.ActualTheme == Surface.ActualTheme,
            "offline sync controls unavailable");
        var original = await ReadSource();
        const string basis = "rules: ['DOMAIN,one.test,DIRECT','DOMAIN,two.test,REJECT','MATCH,DIRECT']\n";
        const string reordered = "rules: ['DOMAIN,two.test,REJECT','DOMAIN,one.test,DIRECT','MATCH,DIRECT']\n";
        string left = CachePath("yaml"), right = CachePath("yaml");
        try
        {
            await File.WriteAllTextAsync(left, basis, StrictUtf8);
            foreach (var (yaml, expected) in new[] {
                (basis, "未变"), (basis.Replace("one.test", "private-note.test"), "内容已变"),
                (reordered, "顺序已变"), (reordered.Replace("MATCH,DIRECT", "MATCH,REJECT"), "内容和顺序已变") })
            {
                await File.WriteAllTextAsync(right, yaml, StrictUtf8);
                bool shown = false;
                bool applied = await Preview(right, compareWith: left, confirm: summary =>
                {
                    shown = summary.Contains($"规则 3 → 3（{expected}）") && Private(summary) &&
                        summary.Contains(yaml == basis ? "原文一致（各 1 行）" : "首处差异：第 1 行");
                    return Task.FromResult(false);
                });
                Check(shown && !applied && await ReadSource() == original, "rule difference or cancellation: " + expected);
            }
            Console.WriteLine($"rule-review/{theme}: unchanged, replacement, reorder and combined edits preserved the selected profile");
        }
        finally { ReleaseCache(left); ReleaseCache(right); }
        void FillSecrets()
        {
            if (SyncProvider.SelectedIndex == 1) AccessId.Password = access;
            StorageSecret.Password = secret;
            VaultPassword.Password = password;
        }
        void CheckCleared(string reason)
        {
            Check(StorageSecret.Password == "" && VaultPassword.Password == "" && AccessId.Password == "", reason);
        }
        DavUser.Text = "operator";
        SyncTarget.Text = "https://dav.invalid:8443/private-object";
        Check(SyncDestinationLabel.Text.Contains("dav.invalid:8443") && Private(SyncDestinationLabel.Text), "WebDAV display");
        FillSecrets();
        SyncTarget.Text = "https://another.invalid/private-object";
        CheckCleared("WebDAV host retained old credentials");
        await RunSync("status", _ => throw new Exception("credentials sent to changed host"));
        Check(SyncReport.Text.Contains("存储凭据"), "missing reauthorization");
        FillSecrets();
        DavUser.Text = "new-user";
        CheckCleared("account retained old credentials");
        FillSecrets();
        OpenPage(0);
        CheckCleared("navigation left passwords visible");
        OpenPage(3);
        FillSecrets();
        SetForeground(false);
        CheckCleared("deactivation retained passwords");
        SetForeground(true);
        var dav = SyncCommand(Destination(), "status", fixture, "", secret, password);
        Check(dav.Environment["CN_WEBDAV_PASSWORD"] == secret && dav.Environment["CN_SYNC_PASSWORD"] == password &&
            !dav.ArgumentList.Contains(secret) && !dav.ArgumentList.Contains(password), "WebDAV secret in arguments");
        SyncTarget.Text += "?key=fixtureSecret";
        StorageSecret.Password = secret;
        VaultPassword.Password = password;
        await RunSync("status", _ => throw new Exception("unsafe WebDAV URL sent"));
        Check(Private(SyncReport.Text) && StorageSecret.Password == "" && VaultPassword.Password == "", "WebDAV form leak");

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var address = (IPEndPoint)listener.LocalEndpoint;
        using var stop = new CancellationTokenSource();
        int failPut = 0, denyGet = 0, revision = 0, requests = 0;
        var server = Task.Run(async () =>
        {
            byte[] body = [];
            try
            {
                while (true)
                {
                    using var socket = await listener.AcceptTcpClientAsync(stop.Token);
                    socket.ReceiveTimeout = socket.SendTimeout = 5000;
                    using var stream = new BufferedStream(socket.GetStream());
                    var header = new StringBuilder();
                    while (header.Length < 16384)
                    {
                        int next = stream.ReadByte();
                        if (next < 0) throw new EndOfStreamException();
                        header.Append((char)next);
                        if (next == '\n' && header.Length >= 4 && header[^4] == '\r' && header[^3] == '\n' && header[^2] == '\r') break;
                    }
                    Interlocked.Increment(ref requests);
                    var lines = header.ToString().Split("\r\n");
                    Check(lines.Any(line => line.StartsWith("Authorization: AWS4-HMAC-SHA256 ")) &&
                        lines[0].EndsWith(" /cn-test/private-object HTTP/1.1"), "invalid storage request");
                    bool put = lines[0].StartsWith("PUT ");
                    int status;
                    if (put)
                    {
                        int count = int.Parse(lines.Single(s => s.StartsWith("Content-Length: ")).Split(':')[1]);
                        Check(count is > 60 and < 16384, "unexpected vault size");
                        var incoming = new byte[count];
                        stream.ReadExactly(incoming);
                        Check(Encoding.ASCII.GetString(incoming, 0, 4) == "CNS1" && !Encoding.ASCII.GetString(incoming).Contains("MATCH,Local"),
                            "plaintext upload");
                        string condition = revision == 0 ? "If-None-Match: *" : $"If-Match: \"v{revision}\"";
                        int refusal = Interlocked.Exchange(ref failPut, 0);
                        if (!lines.Contains(condition, StringComparer.OrdinalIgnoreCase)) status = 412;
                        else if (refusal != 0) status = refusal;
                        else { body = incoming; Interlocked.Increment(ref revision); status = 200; }
                    }
                    else
                    {
                        Check(lines[0].StartsWith("GET "), "unexpected method");
                        status = Interlocked.Exchange(ref denyGet, 0) != 0 ? 401 : revision == 0 ? 404 : 200;
                    }
                    string tag = status == 200 ? $"ETag: \"v{revision}\"\r\n" : "";
                    stream.Write(Encoding.ASCII.GetBytes($"HTTP/1.1 {status} Storage\r\n{tag}Content-Length: {(put ? 0 : body.Length)}\r\nConnection: close\r\n\r\n"));
                    if (!put) stream.Write(body);
                    stream.Flush();
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        });
        try
        {
            SyncProvider.SelectedIndex = 1;
            foreach (var field in new[] { SyncTarget, SyncBucket, SyncKey, SyncRegion })
            {
                FillSecrets();
                field.Text = "changed";
                CheckCleared("S3 destination retained secrets");
            }
            FillSecrets();
            PathStyle.IsChecked = true;
            CheckCleared("S3 addressing retained secrets");
            FillSecrets();
            AccessId.Password = "different";
            Check(AccessId.Password == "different" && StorageSecret.Password == "" && VaultPassword.Password == "",
                "S3 account change retained passwords or erased the new ID");
            SyncRegion.Text = "test-1";
            SyncBucket.Text = "cn-test";
            SyncKey.Text = "backup.cns";
            SyncTarget.Text = "https://storage.example.invalid:8443";
            var savedSize = AppWindow.Size;
            await ResizeCaptureWindow(500, 900);
            await WaitForLayout(SyncPull);
            ScrollTo(SyncDestinationLabel);
            await Task.Yield();
            Surface.UpdateLayout();
            var firstButton = SyncPull.TransformToVisual(SyncPanel).TransformPoint(default);
            var secondButton = SyncCompare.TransformToVisual(SyncPanel).TransformPoint(default);
            Check(SyncDestinationLabel.Text.Contains("storage.example.invalid:8443") && !SyncDestinationLabel.IsTextTrimmed &&
                Private(SyncDestinationLabel.Text) && SyncPull.ActualHeight >= 44 && SyncCompare.ActualHeight >= 44 &&
                firstButton.X >= 0 && firstButton.X + SyncPull.ActualWidth <= secondButton.X &&
                secondButton.X + SyncCompare.ActualWidth <= SyncPanel.ActualWidth + .5, "narrow sync destination clipped");
            CheckCleared("capture contains a credential");
            await Capture(Surface, "sync-destination", theme, commit, output, AppWindow.Size.Width, AppWindow.Size.Height,
                (frame, pixels) => {
                    // After resizing, layout may already report the new offset while
                    // the compositor is still showing the previous local-profile pane.
                    var top = SyncDestinationLabel.TransformToVisual(Scroller).TransformPoint(default).Y;
                    var bottom = SyncCompare.TransformToVisual(Scroller).TransformPoint(default).Y + SyncCompare.ActualHeight;
                    return top >= -.5 && bottom <= Scroller.ViewportHeight + .5 &&
                        PaintedRows(Surface, SyncDestinationLabel, SyncDestinationLabel.Foreground,
                            SyncDestinationLabel.FontSize * .45, frame, pixels) &&
                        PaintedRows(Surface, SyncPull, SyncPull.Background, 32, frame, pixels);
                });
            await ResizeCaptureWindow(savedSize.Width, savedSize.Height);
            SyncKey.Text = "private-object";
            SyncTarget.Text = "https://" + address;
            var destination = Destination();
            var root = Path.Combine(smokeDirectory, "Sync", destination.Id);
            var peer = Path.Combine(Directory.CreateDirectory(Path.Combine(smokeDirectory, "peer")).FullName, "profile.yaml");
            Task<string> Loopback(ProcessStartInfo start)
            {
                Check(start.Environment["AWS_ACCESS_KEY_ID"] == access && start.Environment["AWS_SECRET_ACCESS_KEY"] == secret &&
                    start.Environment["CN_SYNC_PASSWORD"] == password && !start.ArgumentList.Any(arg => arg == access || arg == secret || arg == password),
                    "S3 credential handling");
                int endpoint = start.ArgumentList.IndexOf("--endpoint") + 1;
                Check(endpoint > 0 && start.ArgumentList[endpoint] == "https://" + address, "non-loopback endpoint");
                // Only the test process invokes the CLI's literal-loopback HTTP exception.
                start.ArgumentList[endpoint] = "http://" + address;
                return SyncStatus(start);
            }
            Task<string> Peer(string operation) => Loopback(SyncCommand(destination, operation, peer, access, secret, password));
            SyncSlot.Version Current()
            {
                using var read = new SyncSlot(smokeDirectory, destination.Id);
                return read.Baseline;
            }
            async Task Run(string operation, Func<string, Task<bool>>? review = null)
            {
                if (operation != "undo")
                {
                    AccessId.Password = access;
                    StorageSecret.Password = secret;
                    VaultPassword.Password = password;
                }
                await RunSync(operation, Loopback, review ?? (_ => throw new Exception("unexpected sync confirmation")));
                Check(AccessId.Password == "" && StorageSecret.Password == "" && VaultPassword.Password == "" && Private(SyncReport.Text) &&
                    !runtime.Running && !hadRuntime && !guard.Active && !runtime.TunActive, "leak or implicit connection");
                Check(Directory.EnumerateDirectories(root).Count() == 1 && !Directory.EnumerateFiles(root, "*.bak", SearchOption.AllDirectories).Any() &&
                    !Directory.EnumerateFiles(root, "*.remote-*", SearchOption.AllDirectories).Any(), "temporary plaintext retained");
            }

            await Run("push");
            var first = Current();
            Check(first.Hash == reviewedHash && revision == 1 && await Peer("pull") == "pulled" &&
                await File.ReadAllTextAsync(peer) == original, "independent client did not receive selected source");
            var local = original + "\n# private-note\n";
            Check(await PreviewEdit(original, local, Accept), "local edit not selected");
            Interlocked.Exchange(ref failPut, 403);
            int beforeDenial = requests;
            await Run("push");
            Check(SyncReport.Text.Contains("拒绝访问") && SyncRetry.Visibility == Visibility.Collapsed && retrySync == null &&
                requests == beforeDenial + 2 && Current() == first && revision == 1 && await ReadSource() == local,
                "denied write retried, changed the profile or advanced the checkpoint");
            Interlocked.Exchange(ref failPut, 503);
            await Run("push");
            Check(SyncRetry.Visibility == Visibility.Visible, "missing failure recovery");
            int requestsBeforeRetry = requests;
            AccessId.Password = "otherAccount";
            StorageSecret.Password = secret;
            VaultPassword.Password = password;
            await RunSync("retry", _ => throw new Exception("stale S3 retry sent"));
            CheckCleared("rejected retry retained credentials");
            Check(SyncReport.Text.Contains("账号") && requests == requestsBeforeRetry && Current() == first,
                "S3 retry changed account or advanced baseline");
            Interlocked.Exchange(ref failPut, 503);
            await Run("push");
            Check(SyncRetry.Visibility == Visibility.Visible, "missing retry before target edit");
            SyncKey.Text = "different";
            Check(SyncRetry.Visibility == Visibility.Collapsed && retrySync == null, "old retry survived a target change");
            SyncKey.Text = "private-object";
            Interlocked.Exchange(ref failPut, 503);
            await Run("push");
            Check(SyncRetry.Visibility == Visibility.Visible && Current() == first && revision == 1 && await ReadSource() == local,
                "failed push replaced local mirror");
            await Run("retry");
            var saved = Current();
            Check(revision == 2 && saved.Hash == reviewedHash && saved != first && await Peer("pull") == "pulled" &&
                await File.ReadAllTextAsync(peer) == local, "retry did not send raw YAML");
            var remote = original.Replace("mode: rule", "mode: global").Replace("MATCH,Local", "MATCH,REJECT");
            await File.WriteAllTextAsync(peer, remote, StrictUtf8);
            Check(await Peer("push") == "pushed", "second client push");
            int reviews = 0;
            Task<bool> Cancel(string summary)
            {
                reviews++;
                Check(summary.Contains("S3") && summary.Contains("路由模式 规则 → 全局") && summary.Contains("内容已变") &&
                    summary.Contains("原文对照：") && summary.Contains("首处差异：") && Private(summary) && Current() == saved,
                    "missing redacted source or diff, or premature commit");
                return Task.FromResult(false);
            }
            await Run("pull", Cancel);
            Check(reviews == 1 && Current() == saved && await ReadSource() == local, "cancelled review advanced baseline");
            beforeDenial = requests;
            await Run("pull", _ => { Interlocked.Exchange(ref denyGet, 1); return Task.FromResult(true); });
            Check(SyncReport.Text.Contains("拒绝访问") && SyncRetry.Visibility == Visibility.Collapsed && retrySync == null &&
                requests == beforeDenial + 2 && Current() == saved && await ReadSource() == local,
                "expired review credentials were retried or adopted");
            Console.WriteLine($"sync-denied/{theme}: 403 write and 401 recheck preserved edits and baseline without retry");
            await Run("pull", async _ => { reviews++; await PickProfile(profilePath!); return true; });
            Check(reviews == 2 && Current() == saved && await ReadSource() == local, "replaced session accepted stale review");
            string selected = profilePath!;
            await Run("pull", async _ => { reviews++; await File.WriteAllTextAsync(selected, original, StrictUtf8); return true; });
            Check(reviews == 3 && Current() == saved && await File.ReadAllTextAsync(selected) == original, "external edit overwritten");
            await File.WriteAllTextAsync(selected, local, StrictUtf8);
            var priorState = await File.ReadAllBytesAsync(saved.State);
            await Run("pull", async _ => { reviews++; await File.AppendAllTextAsync(saved.State, " "); return true; });
            Check(reviews == 4 && Current().StateHash != saved.StateHash && await ReadSource() == local, "stale sidecar committed");
            await File.WriteAllBytesAsync(saved.State, priorState);
            await Run("pull", async _ =>
            {
                reviews++;
                remote += "\n# newer\n";
                await File.WriteAllTextAsync(peer, remote, StrictUtf8);
                Check(await Peer("push") == "pushed", "remote race setup");
                return true;
            });
            Check(reviews == 5 && Current() == saved && await ReadSource() == local, "stale remote committed");
            await Run("pull", Accept);
            var adopted = Current();
            Check(adopted.PreviousHash == saved.Hash && adopted.Hash == reviewedHash && await ReadSource() == remote &&
                File.ReadAllBytes(adopted.State).SequenceEqual(File.ReadAllBytes(peer + ".sync.json")), "reviewed pair not adopted");
            int before = requests;
            bool undoReviewed = false;
            await Run("undo", summary =>
            {
                undoReviewed = summary.Contains("上一本机版本") && summary.Contains("原文对照：") &&
                    summary.Contains("首处差异：") && summary.Contains("待重连生效") && Private(summary);
                return Task.FromResult(false);
            });
            Check(undoReviewed && SyncReport.Text.Contains("取消") && Current() == adopted && await ReadSource() == remote,
                "undo cancellation lost previous copy or revealed the profile");
            await File.AppendAllTextAsync(adopted.Previous, "# private-note\n");
            await Run("undo");
            Check(SyncReport.Text.Contains("没有可撤销") && await ReadSource() == remote && Current().PreviousHash != saved.Hash,
                "changed undo target accepted");
            await File.WriteAllTextAsync(adopted.Previous, local, StrictUtf8);
            using (File.OpenRead(Path.Combine(root, "active"))) await Run("undo", Accept);
            Check(Current() == adopted && await ReadSource() == remote && SyncReport.Text.Contains("未能确认"), "failed commit lost previous copy");
            await Run("undo", Accept);
            var restored = Current();
            Check(requests == before && await ReadSource() == local && restored.Hash == saved.Hash && restored.StateHash == adopted.StateHash &&
                restored.PreviousHash == null && revision == 4, "undo touched remote or rewound baseline");
            await Run("status");
            Check(SyncReport.Text.Contains("本机有变更"), "undo not reported as local edit");
            await File.WriteAllTextAsync(peer, remote + "\n# divergent\n", StrictUtf8);
            Check(await Peer("push") == "pushed", "peer divergence");
            foreach (var operation in new[] { "status", "push", "pull" })
            {
                await Run(operation);
                Check(SyncReport.Text.Contains("冲突") && Current() == restored && revision == 5, "conflict overwrote a version");
            }
            await Run("compare", summary =>
            {
                reviews++;
                Check(summary.Contains("只读") && summary.Contains("路由模式 规则 → 全局") &&
                    summary.Contains("原文对照：") && summary.Contains("差异范围：") && Private(summary), "unsafe conflict comparison");
                return Task.FromResult(true);
            });
            Check(reviews == 6 && Current() == restored && revision == 5 && await ReadSource() == local &&
                Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).All(file =>
                {
                    string text = File.ReadAllText(file);
                    return !text.Contains(access) && !text.Contains(secret) && !text.Contains(password);
                }), "comparison adopted or persisted credentials");
            // Reconcile the local edit to the last downloaded bytes, then pull the peer's
            // newer version. Opening a different file with those bytes must not inherit undo.
            Check(await PreviewEdit(local, remote, Accept), "could not reselect the last downloaded bytes");
            var previousHash = reviewedHash;
            await Run("pull", Accept);
            var latest = Current();
            Check(latest.PreviousHash == previousHash && latest.Hash == reviewedHash && await ReadSource() == await File.ReadAllTextAsync(peer),
                "newer remote did not produce a rollback target");
            Check(await Preview(peer, confirm: Accept) && reviewedHash == latest.Hash, "identical file not selected");
            before = requests;
            await Run("undo");
            Check(SyncReport.Text.Contains("没有可撤销") && Current() == latest && profilePath == peer && requests == before,
                "a different file inherited the sync rollback");
            Console.WriteLine($"source-sync-undo/{theme}: PASS previous snapshot binding, same-byte source isolation, cancellation and offline restore");
            Check(await Preview(fixture, confirm: Accept) && await ReadSource() == original, "original file changed");
            SyncProvider.SelectedIndex = 0;
            SyncRegion.Text = SyncBucket.Text = SyncKey.Text = "";
            PathStyle.IsChecked = false;
            OpenPage(0);
            Console.WriteLine($"sync-destination/{theme}: narrow window, painted host, port and pull action, account-bound retry, edits, navigation and focus cleanup passed");
            Console.WriteLine($"sync-review/{theme}: two clients, cancel, stale session/file/baseline/remote, failed publish, retry, offline undo, conflict compare and privacy passed");
        }
        finally { stop.Cancel(); await server; }
    }
}
