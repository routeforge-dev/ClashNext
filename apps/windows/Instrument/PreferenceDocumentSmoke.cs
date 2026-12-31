using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Automation.Provider;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private async Task ExercisePreferenceDocuments(string fixture, string theme, string commit, string output)
    {
        static void Check(bool yes, string reason)
        {
            if (!yes) throw new InvalidDataException("preference-document: " + reason);
        }
        static Task<bool> Accept() => Task.FromResult(true);
        static Task<bool> Reject() => throw new Exception("Unusable preference file reached adoption");
        var prior = File.Exists(DnsFile) ? await File.ReadAllBytesAsync(DnsFile) : null;
        var source = SyncSlot.Hash(fixture);
        var slot = Path.Combine(smokeDirectory, "Sync");
        var records = Directory.GetFiles(slot, "*", SearchOption.AllDirectories).ToDictionary(path => path, path => SyncSlot.Hash(path));
        var previousSize = AppWindow.Size;
        var file = Path.Combine(smokeDirectory, "selected.cns");
        var other = Path.Combine(smokeDirectory, "other.cns");
        const string key = "fixture-selected-only";
        OpenPage(3);
        var sender = new DnsOverrides().WithMode("global").Edit("ipv6", "false").Edit("mixed-port", "9134");
        await File.WriteAllBytesAsync(DnsFile, sender.Encode());
        LoadDns();
        PaintControls();
        await ResizeCaptureWindow(500, 900);
        await ActivateReading(PreferenceToggle);
        await WaitForLayout(PreferenceImport);
        Check(PreferenceFields.Visibility == Visibility.Visible && !PreferenceImport.IsEnabled &&
            !PreferenceExport.IsEnabled && SelectedPreferences().Length == 0, "default selection");
        var choices = PreferenceChoices.Children.OfType<CheckBox>().ToArray();
        var mode = choices.Single(c => (string)c.Tag == "mode");
        var v6 = choices.Single(c => (string)c.Tag == "ipv6");
        async Task Toggle(CheckBox choice)
        {
            var priorCheck = choice.IsChecked;
            ((IToggleProvider)new CheckBoxAutomationPeer(choice)).Toggle();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            while (choice.IsChecked == priorCheck) await Task.Delay(16, timeout.Token);
            Surface.UpdateLayout();
        }
        await Toggle(mode);
        await Toggle(v6);
        Check(PreferenceExport.IsEnabled && PreferenceImport.IsEnabled && SelectedPreferences().Length == 2, "explicit selection");
        var selected = SelectedPreferences();
        var process = PreferenceCommand(fixture, true, key, selected, null);
        Check(!process.ArgumentList.Contains(key) && process.Environment["CN_SYNC_PASSWORD"] == key &&
            !process.Environment.ContainsKey("AWS_SECRET_ACCESS_KEY") && !process.Environment.ContainsKey("CN_WEBDAV_PASSWORD"), "credentials");
        await TransferPreferences(true, file, key, selected, () => Task.FromResult(false));
        Check(!File.Exists(file) && sender.Matches(DnsFile), "cancelled export wrote data");
        var media = Directory.CreateDirectory(Path.Combine(smokeDirectory, "media-" + theme)).FullName;
        var removable = Path.Combine(media, "prefs.cns");
        Task<bool> ReplaceFolder(string previous, bool copy)
        {
            Directory.Move(media, previous);
            Directory.CreateDirectory(media);
            if (copy) File.Copy(Path.Combine(previous, "prefs.cns"), removable);
            return Accept();
        }
        await TransferPreferences(true, removable, key, selected, () => ReplaceFolder(media + "-empty", false));
        Check(!File.Exists(removable) && !File.Exists(Path.Combine(media + "-empty", "prefs.cns")) &&
            PreferenceReport.Text.Contains("重新选择并审阅") && sender.Matches(DnsFile), "replaced export directory");
        await TransferPreferences(true, removable, key, selected, Accept);
        Check(PreferenceReport.Text.Contains("已核对") && File.Exists(removable), "fresh export after media change");
        await TransferPreferences(true, file, key, selected, Accept);
        Check(PreferenceReport.Text.Contains("已核对") && File.Exists(file), "export");
        var original = await File.ReadAllBytesAsync(file);
        await TransferPreferences(true, file, key, selected, Reject);
        Check(File.ReadAllBytes(file).SequenceEqual(original), "overwrote existing export");
        await TransferPreferences(true, other, key, selected, Accept);
        Check(!File.ReadAllBytes(other).SequenceEqual(original), "replacement must have fresh ciphertext");
        await Toggle(v6);
        var local = new DnsOverrides().WithMode("rule").Edit("ipv6", "true").Edit("mixed-port", "7201");
        await File.WriteAllBytesAsync(DnsFile, local.Encode());
        LoadDns();
        PaintControls();
        var subset = SelectedPreferences();
        Check(subset.SequenceEqual(new[] { "mode" }), "wrong subset");
        await TransferPreferences(false, file, "wrong", subset, Reject);
        Check(local.Matches(DnsFile) && previousPreferences == null, "wrong password");
        await TransferPreferences(false, removable, key, subset, () => ReplaceFolder(media + "-original", true));
        Check(local.Matches(DnsFile) && previousPreferences == null && !runtime.Running &&
            SyncSlot.Hash(removable) == SyncSlot.Hash(Path.Combine(media + "-original", "prefs.cns")) &&
            PreferenceReport.Text.Contains("重新选择并审阅") && !PreferenceReport.Text.Contains(media), "replaced import directory");
        ScrollTo(PreferenceHeading);
        await Task.Yield();
        await Capture(Surface, "preference-reselect", theme, commit, output, AppWindow.Size.Width, AppWindow.Size.Height,
            (frame, pixels) => !PreferenceReport.IsTextTrimmed &&
                PreferenceReport.TransformToVisual(Scroller).TransformPoint(default).Y + PreferenceReport.ActualHeight <= Scroller.ViewportHeight + .5 &&
                PaintedRows(Surface, PreferenceReport, PreferenceReport.Foreground, 6, frame, pixels) &&
                PaintedRows(Surface, PreferenceImport, PreferenceImport.Background, 32, frame, pixels));
        await TransferPreferences(false, removable, key, subset, Accept);
        Check(local.WithMode("global").Matches(DnsFile) && previousPreferences != null, "fresh import after media change");
        File.Delete(removable);
        var imported = previousPreferences;
        var originalFolder = smokeDirectory + "-imported";
        var adoptedBytes = File.ReadAllBytes(DnsFile);
        await UndoPreferences(() =>
        {
            Directory.Move(smokeDirectory, originalFolder);
            Directory.CreateDirectory(smokeDirectory);
            File.WriteAllBytes(DnsFile, adoptedBytes);
            return Accept();
        });
        Check(ReferenceEquals(previousPreferences, imported) && PreferenceReport.Text.Contains("未确认撤销") &&
            File.ReadAllBytes(DnsFile).SequenceEqual(adoptedBytes) &&
            File.ReadAllBytes(Path.Combine(originalFolder, Path.GetFileName(DnsFile))).SequenceEqual(adoptedBytes),
            "copied settings folder accepted old undo");
        await UndoPreferences(Reject);
        Check(ReferenceEquals(previousPreferences, imported) && !runtime.Running, "replaced settings folder consumed undo");
        File.Delete(DnsFile);
        Directory.Delete(smokeDirectory);
        Directory.Move(originalFolder, smokeDirectory);
        await UndoPreferences(Accept);
        Check(local.Matches(DnsFile) && previousPreferences == null && !runtime.Running, "media change lost offline undo");
        Console.WriteLine($"preference-undo-location/{theme}: copied folder rejected before and during approval, original restored offline");
        Console.WriteLine($"preference-reselect/{theme}: changed directories rejected, fresh import and offline undo verified");
        var pending = TransferPreferences(false, file, key, subset);
        using var reviewTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        while (!pending.IsCompleted && backupPrompt == null) await Task.Delay(16, reviewTimeout.Token);
        var prompt = backupPrompt ?? throw new InvalidDataException("Missing preference review");
        await WaitForLayout(prompt);
        string content = ((TextBlock)((ScrollViewer)prompt.Content).Content).Text;
        Check(prompt.DefaultButton == ContentDialogButton.Close && content.Contains("规则 → 全局") &&
            !content.Contains("IPv6") && !content.Contains(key) && !content.Contains(file), "review privacy or direction");
        SetForeground(false);
        await pending;
        SetForeground(true);
        Check(local.Matches(DnsFile) && backupPrompt == null && previousPreferences == null, "focus loss");
        await TransferPreferences(false, file, key, subset, () => { File.Move(other, file, true); return Accept(); });
        Check(local.Matches(DnsFile) && previousPreferences == null && PreferenceReport.Text.Contains("未能确认"), "re-encrypted file");
        await TransferPreferences(false, file, key, subset, async () => { await File.WriteAllTextAsync(DnsFile, "{}"); return true; });
        Check(File.ReadAllText(DnsFile) == "{}" && previousPreferences == null, "concurrent settings edit");
        await File.WriteAllBytesAsync(DnsFile, local.Encode());
        LoadDns();
        PaintControls();
        await TransferPreferences(false, file, key, subset, Accept);
        PaintControls();
        var saved = local.WithMode("global");
        Check(saved.Matches(DnsFile) && dns.HasSameValues(saved) && SelectedMode == "global" &&
            NodeIpv6.SelectedIndex == 1 && PreferenceUndo.IsEnabled && !runtime.Running && !guard.Active, "selected override readback");
        await WaitForLayout(PreferenceUndo);
        ScrollTo(PreferenceHeading);
        await Task.Yield();
        Surface.UpdateLayout();
        Check(!PreferenceHeading.IsTextTrimmed && !PreferenceReport.IsTextTrimmed && choices.All(c => c.ActualHeight >= 44) &&
            PreferenceUndo.ActualHeight >= 44 && PreferenceImport.ActualHeight >= 44 && PreferenceExport.ActualHeight >= 44,
            "narrow selection clipped");
        await Capture(Surface, "preference-document", theme, commit, output, AppWindow.Size.Width, AppWindow.Size.Height,
            (frame, pixels) => PreferenceHeading.TransformToVisual(Scroller).TransformPoint(default).Y >= -.5 &&
                PreferenceReport.TransformToVisual(Scroller).TransformPoint(default).Y + PreferenceReport.ActualHeight <= Scroller.ViewportHeight + .5 &&
                PaintedRows(Surface, PreferenceHeading, PreferenceHeading.Foreground, 4, frame, pixels) &&
                PaintedRows(Surface, PreferenceImport, PreferenceImport.Background, 32, frame, pixels) &&
                PaintedRows(Surface, PreferenceUndo, PreferenceUndo.Background, 32, frame, pixels));
        File.Delete(file);
        await UndoPreferences(() => Task.FromResult(false));
        Check(saved.Matches(DnsFile) && previousPreferences != null, "cancel consumed undo");
        await ActivateReading(PreferenceUndo);
        using var undoTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        while (busy && backupPrompt == null) await Task.Delay(16, undoTimeout.Token);
        var undo = backupPrompt ?? throw new InvalidDataException("Missing preference undo");
        await WaitForLayout(undo);
        await ActivateReading(DialogButton(undo, "确认撤销") ?? throw new InvalidDataException("Missing undo confirmation"));
        while (busy) await Task.Delay(16, undoTimeout.Token);
        Check(local.Matches(DnsFile) && dns.HasSameValues(local) && SelectedMode == "rule" && previousPreferences == null &&
            !runtime.Running && SyncSlot.Hash(fixture) == source && records.Count == Directory.GetFiles(slot, "*", SearchOption.AllDirectories).Length &&
            records.All(pair => SyncSlot.Hash(pair.Key) == pair.Value), "offline undo or baseline");
        // Read the independently exported vault via the real CLI. The opposite
        // device also produced a valid vault; swapping it must invalidate review.
        var exports = Path.GetFullPath("../../../fixtures/client-contract/backup/preferences.json", Path.GetDirectoryName(fixture)!);
        using var documents = JsonDocument.Parse(await File.ReadAllBytesAsync(exports));
        var samples = documents.RootElement.GetProperty("samples");
        var passphrase = documents.RootElement.GetProperty("test_password").GetString()!;
        var dnsChoice = choices.Single(c => (string)c.Tag == "dns.ipv6");
        await Toggle(mode);
        await Toggle(dnsChoice);
        var onlyDns = SelectedPreferences();
        Check(onlyDns.SequenceEqual(new[] { "dns.ipv6" }), "DNS-only selection");
        var host = theme == "light" ? "Linux" : "Windows";
        byte[] Export(string system) => samples.GetProperty(system).GetProperty("vault").EnumerateArray().Select(b => b.GetByte()).ToArray();
        var sample = samples.GetProperty(host);
        var selectedFields = sample.GetProperty("selected");
        var aaaa = selectedFields.GetProperty("dns.ipv6").GetBoolean();
        Check(aaaa != selectedFields.GetProperty("ipv6").GetBoolean(), "independent IPv6 values");
        var receiver = local.WithMode("direct").Edit("ipv6", aaaa ? "true" : "false");
        await File.WriteAllBytesAsync(DnsFile, receiver.Encode());
        LoadDns();
        PaintControls();
        var bytes = Export(host);
        await File.WriteAllBytesAsync(file, bytes);
        await TransferPreferences(false, file, passphrase, onlyDns, async () =>
        {
            await File.WriteAllBytesAsync(file, Export(host == "Linux" ? "Windows" : "Linux"));
            return true;
        });
        Check(receiver.Matches(DnsFile) && previousPreferences == null && PreferenceReport.Text.Contains("未能确认"), "desktop swap");
        await File.WriteAllBytesAsync(file, bytes);
        await TransferPreferences(false, file, passphrase, onlyDns, Accept);
        var adopted = receiver.Edit("dns.ipv6", aaaa ? "true" : "false");
        Check(adopted.Matches(DnsFile) && dns.HasSameValues(adopted) && previousPreferences != null && !runtime.Running &&
            SyncSlot.Hash(file).Equals(sample.GetProperty("vault_sha256").GetString(), StringComparison.OrdinalIgnoreCase), "desktop subset");
        File.Delete(file);
        await Toggle(mode);
        Check(PreferenceExport.IsEnabled && SelectedPreferences().Length == 2, "return selection");
        await TransferPreferences(true, file, passphrase, SelectedPreferences(), Accept);
        var digest = SyncSlot.Hash(file).ToLowerInvariant();
        Check(PreferenceReport.Text.Contains("已核对 2 项") && digest != sample.GetProperty("vault_sha256").GetString() &&
            adopted.Matches(DnsFile) && previousPreferences != null, "export changed adoption or replayed input");
        if (Environment.GetEnvironmentVariable("CN_PREFERENCE_RETURNS") is string directory)
            File.Move(file, Path.Combine(directory, $"return-{host}-{digest}.cns"));
        else File.Delete(file);
        await Toggle(mode);
        await UndoPreferences(Accept);
        Check(receiver.Matches(DnsFile) && dns.HasSameValues(receiver) && previousPreferences == null, "offline desktop undo");
        await Toggle(dnsChoice);
        await Toggle(mode);
        Console.WriteLine($"preference-replay/{theme}: {host} swap rejected, DNS only and offline undo passed");
        await ExerciseRemotePreferences(theme, commit, output, sender, local, mode, v6);
        Check(SyncSlot.Hash(fixture) == source && records.Count == Directory.GetFiles(slot, "*", SearchOption.AllDirectories).Length &&
            records.All(pair => SyncSlot.Hash(pair.Key) == pair.Value), "preference sync changed profile or checkpoint");
        if (prior == null) File.Delete(DnsFile); else await File.WriteAllBytesAsync(DnsFile, prior);
        LoadDns();
        await PickProfile(fixture);
        await ResizeCaptureWindow(previousSize.Width, previousSize.Height);
        OpenPage(0);
        Console.WriteLine($"preference-document/{theme}: selected export, cancel, wrong password, stale ciphertext, concurrent settings, partial import, readback and offline undo passed");
    }
}
