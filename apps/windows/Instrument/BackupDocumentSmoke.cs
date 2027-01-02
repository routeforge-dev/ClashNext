using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private async Task ExerciseBackupDocuments(string fixture, string theme, string commit, string output)
    {
        static void Check(bool valid, string message)
        {
            if (!valid) throw new InvalidDataException("backup-document: " + message);
        }
        static Task<bool> Accept(string _) => Task.FromResult(true);
        static Task<bool> RejectReview(string _) => throw new Exception("Invalid backup reached confirmation");
        const string password = "fixture-file-key";
        OpenPage(3);
        PaintControls();
        var original = await ReadSource();
        var folder = Directory.CreateDirectory(Path.Combine(smokeDirectory, "documents")).FullName;
        var target = Path.Combine(folder, "private-object.cns");
        var other = Path.Combine(folder, "replacement.cns");
        var checkpoints = Directory.GetFiles(Path.Combine(smokeDirectory, "Sync"), "*", SearchOption.AllDirectories)
            .ToDictionary(file => file, file => SyncSlot.Hash(file));
        var prompt = BackupPassword(true);
        var dialog = backupPrompt ?? throw new InvalidDataException("Missing file password dialog");
        await WaitForLayout(dialog);
        var form = (StackPanel)((ScrollViewer)dialog.Content).Content;
        var keys = form.Children.OfType<PasswordBox>().ToArray();
        Check(keys.Length == 2 && keys.All(k => k.PasswordRevealMode == PasswordRevealMode.Hidden) &&
            !dialog.IsPrimaryButtonEnabled && dialog.DefaultButton == ContentDialogButton.Close, "unsafe password dialog");
        keys[0].Password = password;
        keys[1].Password = "different";
        Check(!dialog.IsPrimaryButtonEnabled, "unequal passphrases");
        keys[1].Password = password;
        Check(dialog.IsPrimaryButtonEnabled, "equal passphrases left submit disabled");
        keys[0].Password = "changed";
        Check(!dialog.IsPrimaryButtonEnabled, "editing the first field retained approval");
        keys[1].Password = keys[0].Password;
        Check(dialog.IsPrimaryButtonEnabled, "corrected repeat did not enable submission");
        var prefix = new string('x', 1024);
        keys[0].Password = prefix;
        keys[1].Password = prefix;
        Check(dialog.IsPrimaryButtonEnabled, "maximum ASCII passphrase rejected");
        keys[1].Password = prefix + "a";
        Check(!dialog.IsPrimaryButtonEnabled && keys[1].Password.Length == 1025, "repeat truncated to an approved prefix");
        keys[0].Password = prefix + "a";
        Check(!dialog.IsPrimaryButtonEnabled && keys[0].Password.Length == 1025, "matching overlong passphrases approved");
        var maximum = new string('界', 341) + "x";
        Check(ValidBackupKey(maximum) && !ValidBackupKey(maximum + "y") && !ValidBackupKey(new string('界', 342)),
            "1024-byte UTF-8 document password boundary");
        keys[0].Password = keys[1].Password = maximum;
        Check(dialog.IsPrimaryButtonEnabled, "correcting a rejected password did not restore submission");
        SetForeground(false);
        Check(await prompt == null && keys.All(k => k.Password == "") && backupPrompt == null, "password retained after focus loss");
        SetForeground(true);
        var command = BackupCommand(fixture, target, password, reviewedHash);
        Check(!command.ArgumentList.Contains(password) && command.Environment["CN_SYNC_PASSWORD"] == password &&
            !command.Environment.ContainsKey("AWS_SECRET_ACCESS_KEY") && !command.Environment.ContainsKey("CN_WEBDAV_PASSWORD"), "credential isolation");
        await ExportBackup(target, password);
        Check(File.Exists(target) && BackupReport.Text.Contains("已核对"), "document export or readback");
        var first = await File.ReadAllBytesAsync(target);
        Check(first.AsSpan(0, 4).SequenceEqual("CNS1"u8) && !System.Text.Encoding.ASCII.GetString(first).Contains("MATCH,Local"),
            "missing encrypted file");
        await ApplyBackup(target, password, RejectReview);
        Check(BackupReport.Text.Contains("相同") && previousBackup == null && profilePath == fixture, "unchanged restore");
        await ExportBackup(target, password);
        Check(BackupReport.Text.Contains("未能确认") && File.ReadAllBytes(target).SequenceEqual(first), "overwrote existing document");
        await ExportBackup(other, password);
        Check(!File.ReadAllBytes(other).SequenceEqual(first), "re-encryption did not produce a replacement");
        var local = original.Replace("mode: rule", "mode: global").Replace("MATCH,Local", "MATCH,REJECT") + "\n# private-note\n";
        Check(await PreviewEdit(original, local, Accept), "local comparison setup");
        var path = profilePath!;
        await ApplyBackup(target, password, _ =>
        {
            File.Delete(target);
            return Task.FromResult(true);
        });
        Check(!File.Exists(target) && BackupReport.Text.Contains("未能确认") && await ReadSource() == local, "removed file adopted");
        await File.WriteAllBytesAsync(target, first);
        await ApplyBackup(target, "wrong", RejectReview);
        Check(BackupReport.Text.Contains("未能确认") && await ReadSource() == local, "wrong password changed profile");
        int reviews = 0;
        await ApplyBackup(target, password, summary =>
        {
            reviews++;
            Check(summary.Contains("全局 → 规则") && summary.Contains("内容已变") && !summary.Contains("private-") &&
                summary.Contains("原文对照：") && summary.Contains("首处差异：") && summary.Contains("加密备份") &&
                !summary.Contains(password), "unsafe or incomplete preview");
            return Task.FromResult(false);
        });
        Check(reviews == 1 && BackupReport.Text.Contains("已取消") && previousBackup == null, "cancelled restore");
        await ApplyBackup(target, password, _ =>
        {
            reviews++;
            File.Move(other, target, true);
            return Task.FromResult(true);
        });
        Check(reviews == 2 && BackupReport.Text.Contains("未能确认") && await ReadSource() == local, "re-encrypted document adopted");
        await ApplyBackup(target, password, async _ => { reviews++; await PickProfile(path); return true; });
        Check(reviews == 3 && BackupReport.Text.Contains("未能确认") && profilePath == path, "stale session replaced");
        await ApplyBackup(target, password, async _ => { reviews++; await File.AppendAllTextAsync(path, "# edited\n"); return true; });
        Check(reviews == 4 && BackupReport.Text.Contains("未能确认") && await File.ReadAllTextAsync(path) == local + "# edited\n", "external edit lost");
        await File.WriteAllTextAsync(path, local, StrictUtf8);
        await ApplyBackup(target, password, Accept);
        Check(await ReadSource() == original && previousBackup != null && !File.Exists(path) && !runtime.Running, "reviewed version not adopted");
        var previous = previousBackup!;
        var staged = profilePath!;
        File.Delete(target);
        await ApplyBackup(target, password, RejectReview);
        Check(ReferenceEquals(previous, previousBackup) && profilePath == staged, "missing media lost undo");
        await ApplyBackup(null, null, _ => Task.FromResult(false));
        Check(ReferenceEquals(previous, previousBackup) && await ReadSource() == original, "cancelled undo consumed previous copy");
        var size = AppWindow.Size;
        PaintControls();
        await ResizeCaptureWindow(500, 900);
        await WaitForLayout(BackupUndo);
        ScrollTo(BackupHeading);
        await Task.Yield();
        Surface.UpdateLayout();
        Check(BackupCreate.IsEnabled && BackupRestore.IsEnabled && BackupUndo.IsEnabled &&
            BackupCreate.ActualHeight >= 44 && BackupRestore.ActualHeight >= 44 && BackupUndo.ActualHeight >= 44 &&
            !BackupHeading.IsTextTrimmed && !BackupReport.IsTextTrimmed, "clipped file actions");
        await Capture(Surface, "backup-document", theme, commit, output, AppWindow.Size.Width, AppWindow.Size.Height,
            (frame, pixels) => BackupHeading.TransformToVisual(Scroller).TransformPoint(default).Y >= -.5 &&
                BackupReport.TransformToVisual(Scroller).TransformPoint(default).Y + BackupReport.ActualHeight <= Scroller.ViewportHeight + .5 &&
                PaintedRows(Surface, BackupHeading, BackupHeading.Foreground, 4, frame, pixels) &&
                PaintedRows(Surface, BackupRestore, BackupRestore.Background, 32, frame, pixels) &&
                PaintedRows(Surface, BackupUndo, BackupUndo.Background, 32, frame, pixels));
        await ActivateReading(BackupUndo);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        while (busy && backupPrompt == null) await Task.Delay(16, timeout.Token);
        var undo = backupPrompt ?? throw new InvalidDataException("File rollback not offered");
        await WaitForLayout(undo);
        Check(undo.DefaultButton == ContentDialogButton.Close && DialogButton(undo, "取消") != null, "undo missing cancel action");
        Check(undo.Content is ScrollViewer { Content: TextBlock report } && report.Text.Contains("恢复前副本") &&
            report.Text.Contains("原文对照：") && report.Text.Contains("首处差异：") && !report.Text.Contains("private-"),
            "file undo missing private source comparison");
        await ActivateReading(DialogButton(undo, "仅恢复本机") ?? throw new InvalidDataException("Missing rollback action"));
        while (busy) await Task.Delay(16, timeout.Token);
        Check(BackupReport.Text.Contains("已离线撤销") && previous.Bytes.All(b => b == 0) && previousBackup == null &&
            BackupUndo.Visibility == Visibility.Collapsed && await ReadSource() == local && !File.Exists(staged), "offline undo");
        await ApplyBackup(null, null, RejectReview);
        Check(BackupReport.Text.Contains("没有可撤销") && await ReadSource() == local, "undo replayed");
        // The CI argument points at apps/windows/ci/local.yaml. Do not package
        // test documents with the application or reuse the current CLI to seal them.
        var exports = Path.GetFullPath("../../../fixtures/client-contract/backup/desktop.json", Path.GetDirectoryName(fixture)!);
        using var data = JsonDocument.Parse(await File.ReadAllBytesAsync(exports));
        var sender = theme == "light" ? "Linux" : "Windows";
        var sample = data.RootElement.GetProperty("samples").GetProperty(sender);
        var ciphertext = sample.GetProperty("vault").EnumerateArray().Select(b => b.GetByte()).ToArray();
        var expected = sample.GetProperty("profile_utf8").GetString()!;
        var key = data.RootElement.GetProperty("test_password").GetString()!;
        await File.WriteAllBytesAsync(target, ciphertext);
        await ApplyBackup(target, key, Accept);
        Check(await ReadSource() == expected && previousBackup != null && !runtime.Running &&
            SyncSlot.Hash(target).Equals(sample.GetProperty("vault_sha256").GetString(), StringComparison.OrdinalIgnoreCase),
            "desktop document changed or not adopted");
        File.Delete(target);
        await ApplyBackup(null, null, Accept);
        Check(await ReadSource() == local && previousBackup == null, "desktop restore could not be undone offline");
        Console.WriteLine($"backup-replay/{theme}: {sender} bytes, unchanged ciphertext and offline undo passed");
        Check(await Preview(fixture, confirm: Accept) && await ReadSource() == original && subscriptionCache == null &&
            !Directory.EnumerateFiles(folder).Any() && !Directory.EnumerateFiles(CacheDirectory).Any() &&
            Directory.GetFiles(Path.Combine(smokeDirectory, "Sync"), "*", SearchOption.AllDirectories).Length == checkpoints.Count &&
            checkpoints.All(pair => SyncSlot.Hash(pair.Key) == pair.Value), "file operation changed source, cache or remote checkpoint");
        await ResizeCaptureWindow(size.Width, size.Height);
        OpenPage(0);
        Console.WriteLine($"backup-document/{theme}: protected prompt, fresh CNS1, no overwrite, cancel, stale ciphertext/session/source, offline undo and checkpoint isolation passed");
    }
}
