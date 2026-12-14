import AppIntents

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
