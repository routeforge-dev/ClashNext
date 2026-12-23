import AppIntents

struct SwitchPolicyIntent: AppIntent {
    static let title: LocalizedStringResource = "切换 ClashNext 策略"
    static let description = IntentDescription("仅切换当前已连接的系统隧道手选组，不保存到订阅。")
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication

    @Parameter(title: "手选策略组") var group: String
    @Parameter(title: "成员名称") var member: String

    func perform() async throws -> some IntentResult & ProvidesDialog {
        try await requestConfirmation(result: .result(dialog: "仅本次连接将「\(group)」切换到「\(member)」？"))
        try await TunnelControl.shared.selectPolicy(group: group, member: member)
        return .result(dialog: "已从运行中的系统隧道确认策略切换。")
    }
}

// App targets only (not the widget extension): one AppShortcutsProvider per app.
struct ClashNextShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: ConnectIntent(),
            phrases: [
                "连接 \(.applicationName)",
                "用 \(.applicationName) 连接",
                "打开 \(.applicationName) 代理"
            ],
            shortTitle: "连接",
            systemImageName: "power"
        )
        AppShortcut(
            intent: DisconnectIntent(),
            phrases: [
                "断开 \(.applicationName)",
                "关闭 \(.applicationName) 代理"
            ],
            shortTitle: "断开",
            systemImageName: "stop.circle"
        )
        AppShortcut(
            intent: ToggleConnectionIntent(),
            phrases: [
                "切换 \(.applicationName) 连接",
                "切换 \(.applicationName)"
            ],
            shortTitle: "切换连接",
            systemImageName: "arrow.triangle.2.circlepath"
        )
        AppShortcut(
            intent: SwitchPolicyIntent(),
            phrases: ["切换 \(.applicationName) 策略"],
            shortTitle: "切换策略",
            systemImageName: "arrow.triangle.branch"
        )
        AppShortcut(
            intent: ConnectionStatusIntent(),
            phrases: [
                "\(.applicationName) 连接状态",
                "\(.applicationName) 连上了吗"
            ],
            shortTitle: "连接状态",
            systemImageName: "info.circle"
        )
    }
}
