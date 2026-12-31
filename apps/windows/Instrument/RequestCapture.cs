using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    // Consent only permits displaying this child's summaries. The switch itself always reads the snapshot.
    private ulong? requestGrant;
    private RequestSummary[] recentRequests = [];
    private bool? CaptureReading => sample?["capabilities"] is JsonObject capabilities &&
        capabilities["requests"] is JsonValue value && value.TryGetValue<bool>(out var active) ? active : null;

    private sealed record RequestSummary(ulong Seq, ulong Connection, DateTimeOffset Time, string Protocol,
        string? Method, ushort? Status, string? Reason, ulong Upload, ulong Download, string Rule, string Chain)
    {
        private string Observation => Status switch
        {
            null => "未观测", >= 400 => $"HTTP 错误 {Status}", _ => $"已观测 {Status}"
        };
        public string Label => $"{Time:HH:mm:ss}  │  {Protocol} {Method}\n#{Seq}  /  {Observation}　{Rule}";
        // Only parse the allow-listed, anonymized label from the request itself. Never join it
        // to a live connection, whose host, names and exit IP are outside the private grant.
        public ulong? RuleIndex
        {
            get
            {
                int start = Rule.IndexOf('[');
                return start > 0 && ulong.TryParse(Rule.AsSpan(start + 1, Rule.Length - start - 2), out var index) ? index : null;
            }
        }
        public string Details => $"连接 #{Connection}  /  {Protocol} {Method}\n状态：{Observation}" +
            (Reason == null ? "\n" : $" · {Reason}\n") +
            $"连接上传 {Upload:N0} B  /  下载 {Download:N0} B\n规则：{Rule}\n策略链（叶子在前）\n{Chain}";
        public override string ToString() => Label;

        public bool Matches(int protocol, int status) =>
            (protocol == 0 || (protocol == 1 ? Protocol == "HTTP" : Protocol == "HTTPS")) && (status switch
            {
                1 => Status >= 400, 2 => Status == null, 3 => Status < 400, _ => true
            });

        private static string? Text(JsonNode? node) =>
            node is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;
        private static string Hop(JsonNode? node) => Text(node) is string name &&
            Regex.IsMatch(name, @"\A(?:DIRECT|REJECT|(?:NODE|GROUP)-[0-9a-f]{8})\z") ? name : "—";
        private static string RuleLabel(string? label) => label is "DIRECT" or "GLOBAL" || label != null &&
            Regex.IsMatch(label, @"\A(?:DOMAIN|DOMAIN-WILDCARD|DOMAIN-SET|SRC-IP|IN-PORT|AND|OR|NOT|DOMAIN-SUFFIX|" +
                @"DOMAIN-KEYWORD|DOMAIN-REGEX|GEOSITE|IP-CIDR6?|GEOIP|IP-ASN|PROCESS-NAME|PROCESS-PATH|DST-PORT|" +
                @"SRC-PORT|NETWORK|PROTOCOL|URL-REGEX|USER-AGENT|RULE-SET|TAILSCALE-MAGIC|SUBNET|MATCH)\[[0-9]{1,20}\]\z")
                ? label : "—";

        public static RequestSummary? Read(JsonObject row)
        {
            ulong? Number(string key) => row[key] is JsonValue n && n.TryGetValue<ulong>(out var value) ? value : null;
            var protocol = Text(row["protocol"]);
            if (protocol is not ("http" or "https") || Number("seq") is not ulong seq ||
                Number("connection_id") is not ulong connection || Number("unix_ms") is not ulong ms ||
                ms > 253402300799999 || Number("upload") is not ulong upload || Number("download") is not ulong download)
                return null;
            string? method = Text(row["method"]);
            if (method is not ("GET" or "HEAD" or "POST" or "PUT" or "PATCH" or "DELETE" or "OPTIONS" or "CONNECT" or "TRACE"))
                method = null;
            ushort? status = Number("status") is ulong code and >= 100 and <= 999 ? (ushort)code : null;
            // A missing HTTP status alone says nothing about the transport. Never bind raw diagnostics.
            string? reason = status switch
            {
                400 => "请求无效", 401 => "需要认证", 403 => "拒绝访问", 404 => "未找到", 429 => "请求过多",
                500 => "服务端错误", 502 => "网关错误", 503 => "服务暂不可用", 504 => "网关超时",
                >= 400 and < 500 => "客户端请求错误", >= 500 and < 600 => "服务端错误",
                null when row["status"] == null => Text(row["failure"]) switch
                {
                    "upstream_reset" => "上游连接重置", "upstream_timeout" => "上游连接超时",
                    "upstream_io" => "上游传输错误", _ => null
                },
                _ => null
            };
            string chain = row["chains"] is JsonArray { Count: > 0 } hops ? string.Join(" → ", hops.Select(Hop)) : "—";
            return new(seq, connection, DateTimeOffset.FromUnixTimeMilliseconds((long)ms).ToLocalTime(),
                protocol == "http" ? "HTTP" : "HTTPS", method, status, reason, upload, download,
                RuleLabel(Text(row["rule"])), chain);
        }
    }

    private void AdoptSample(JsonObject? next)
    {
        // Session rows retain their parent JSON tree. Detach requests before anything can bind to it.
        var rows = next?["requests"] as JsonArray;
        next?.Remove("requests");
        sample = next;
        sampleSession = runtime.SessionId;
        if (!runtime.Running || CaptureReading == false || requestGrant != runtime.SessionId)
        {
            if (requestGrant != null) ClearRequests();
            return;
        }
        var summaries = CaptureReading == true && rows != null
            ? Enumerable.Range(0, Math.Min(rows.Count, 64)).Select(i => rows[rows.Count - i - 1])
                .OfType<JsonObject>().Select(RequestSummary.Read).OfType<RequestSummary>().ToArray()
            : Array.Empty<RequestSummary>();
        if (recentRequests.SequenceEqual(summaries)) return;
        recentRequests = summaries;
        PaintRequests();
    }

    private void ClearRequests()
    {
        requestGrant = null;
        recentRequests = [];
        RequestResults.Visibility = Visibility.Collapsed;
        RequestGrid.Visibility = Visibility.Collapsed;
        RequestRows.SelectedItem = null;
        RequestRows.ItemsSource = null;
        RequestDetail.Text = RequestCount.Text = "";
        ProtocolFilter.SelectedIndex = StatusFilter.SelectedIndex = 0;
        if (RequestTab.IsChecked == true && sessionRule != null) ClearRuleDrill(ClearRule, null!);
    }

    private void PaintCaptureControls(bool live)
    {
        if (!live && requestGrant != null) ClearRequests();
        bool? active = live ? CaptureReading : false;
        bool supported = !live || sample == null || CaptureReading.HasValue;
        if (!supported && RequestTab.IsChecked == true) SessionTab.IsChecked = true;
        RequestTab.Visibility = Show(supported);
        bool visible = active == true && requestGrant == runtime.SessionId;
        RequestTab.Content = active == true ? "请求摘要 / 观测中" : "请求摘要";
        RequestState.Text = active switch { true => "正在观测", false => "请求观测已关闭", null => "观测状态未确认" };
        CaptureButton.Content = active == false ? "本次开启" : "停止并清空";
        CaptureButton.IsEnabled = live && !busy && !quitting;
        CaptureScope.Text = !live ? "连接本机内核后，可为本次连接开启匿名请求摘要。" :
            active == null ? "暂时无法读取本机状态。可停止观测，或断开连接以清空记录。" :
            active == false ? "仅保留最近 64 条匿名摘要。停止、断开或重载配置即清空，下次需重新确认。" :
            !visible ? "本机仍在观测，摘要已隐藏。请停止观测或断开连接。" :
            "仅本次连接，最多 64 条。状态码 ≥ 400 为 HTTP 错误。未观测指没有 HTTP 状态，不代表失败；明确的传输错误在详情中列出。";
        if (visible && RequestResults.Visibility != Visibility.Visible) PaintRequests();
        RequestResults.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void ToggleCapture(object sender, RoutedEventArgs e) => await ChangeCapture(async () =>
    {
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme,
            Title = "为本次连接开启请求观测？",
            Content = "仅在本机内存保留新连接的最近 64 条匿名摘要，包括时间、协议、方法、响应状态、连接编号与流量、规则和策略链。不保存网址、域名、请求头或正文，不解密 HTTPS。停止、断开或重载配置后即清空。",
            PrimaryButtonText = "本次开启", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close };
        return await dialog.ShowAsync() == ContentDialogResult.Primary;
    });

    private Task ChangeCapture(Func<Task<bool>> confirm) => Action(async () =>
    {
        if (!runtime.Running) return;
        ulong session = runtime.SessionId;
        bool enable = CaptureReading == false;
        if (enable && (!await confirm() || quitting || !runtime.Running || session != runtime.SessionId || CaptureReading != false)) return;
        if (!enable) ClearRequests();
        bool accepted = false;
        try
        {
            await runtime.SetRequestCapture(session, enable);
            accepted = true;
        }
        catch (Exception error) when (error is HttpRequestException or InvalidOperationException or
            InvalidDataException or OperationCanceledException or JsonException) { }
        if (session != runtime.SessionId || quitting) return;
        if (enable && accepted) requestGrant = session;
        await Refresh();
        if (session == runtime.SessionId && (!accepted || CaptureReading != enable))
            Notice.Text = "请求观测变更未确认，请核对当前状态。如仍在观测，可再次停止或断开连接。";
    });

    private void ChangeObservation(object sender, RoutedEventArgs e)
    {
        if (SessionPane == null) return;
        bool requests = ReferenceEquals(sender, RequestTab);
        RequestPane.Visibility = requests ? Visibility.Visible : Visibility.Collapsed;
        SessionPane.Visibility = SessionScope.Visibility = requests ? Visibility.Collapsed : Visibility.Visible;
        if (!requests) PaintSessions();
        PaintRuleChip();
    }

    private void ResizeObservations(bool narrow)
    {
        RequestTrack.Width = narrow ? new GridLength(0) : new GridLength(1, GridUnitType.Star);
        RequestGrid.ColumnSpacing = narrow ? 0 : 16;
        RequestGrid.RowSpacing = narrow ? 8 : 0;
        Grid.SetColumn(RequestDetail, narrow ? 0 : 1);
        Grid.SetRow(RequestDetail, narrow ? 1 : 0);
        SessionTrack.Width = narrow ? new GridLength(0) : new GridLength(2, GridUnitType.Star);
        SessionPane.ColumnSpacing = narrow ? 0 : 12;
        SessionPane.RowSpacing = narrow ? 12 : 0;
        Grid.SetColumn(SessionDetail, narrow ? 0 : 1);
        Grid.SetRow(SessionDetail, narrow ? 1 : 0);

        // In a single column the page owns scrolling, including keyboard navigation.
        void SetViewport(ListView list, double limit)
        {
            list.MaxHeight = narrow ? double.PositiveInfinity : limit;
            ScrollViewer.SetVerticalScrollMode(list, narrow ? ScrollMode.Disabled : ScrollMode.Enabled);
            ScrollViewer.SetVerticalScrollBarVisibility(list, narrow ? ScrollBarVisibility.Disabled : ScrollBarVisibility.Auto);
        }
        SetViewport(RequestRows, 330);
        SetViewport(Sessions, 540);
    }

    private void FilterRequests(object sender, SelectionChangedEventArgs e)
    {
        if (requestGrant != null && RequestRows != null) PaintRequests();
    }

    private void PaintRequests()
    {
        int protocol = ProtocolFilter.SelectedIndex, status = StatusFilter.SelectedIndex;
        var filtered = sessionRule == null && protocol == 0 && status == 0 ? recentRequests :
            recentRequests.Where(r => (sessionRule == null || r.RuleIndex == sessionRule) && r.Matches(protocol, status)).ToArray();
        RequestCount.Text = recentRequests.Length == 0 ? "等待新连接的首条 HTTP 请求或 HTTPS 握手。" :
            filtered.Length == 0 ? "没有符合筛选条件的请求。" : $"显示 {filtered.Length} / {recentRequests.Length} 条，最新在前";
        // Keep the filters and empty-state message visible, but never measure an empty
        // ListView inside the page ScrollViewer while the selection is being cleared.
        if (filtered.Length == 0)
        {
            RequestGrid.Visibility = Visibility.Collapsed;
            RequestRows.SelectedItem = null;
            RequestRows.ItemsSource = null;
            RequestDetail.Text = "";
            return;
        }
        ulong? selected = (RequestRows.SelectedItem as RequestSummary)?.Seq;
        RequestRows.ItemsSource = filtered;
        RequestRows.SelectedItem = filtered.FirstOrDefault(row => row.Seq == selected) ?? filtered[0];
        RequestDetail.Text = (RequestRows.SelectedItem as RequestSummary)?.Details ?? "";
        RequestGrid.Visibility = Visibility.Visible;
    }

    private void InspectRequest(object sender, SelectionChangedEventArgs e) =>
        RequestDetail.Text = (RequestRows.SelectedItem as RequestSummary)?.Details ?? "";
}
