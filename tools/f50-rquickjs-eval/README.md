# F5.0 rquickjs 评估

候选：`rquickjs = "=0.10.0"`（MIT，声明 `rust-version = 1.82`；0.11 起要求 1.85+，不可用）。
桌面三元组用 crate 自带的预生成绑定；Android、iOS、OpenHarmony 需开启 `bindgen` 特性在构建时生成（`bindgen 0.72.1`，BSD-3-Clause，仅构建期依赖）。

## 结果（GitHub Actions，Rust 1.82，`opt-level="z"`、LTO、strip）

| 目标 | 构建 | 运行 | 体积 / 常驻内存 |
| --- | --- | --- | --- |
| Linux x86_64 | 通过 | 通过，8 MiB 内存上限生效 | 可执行 1,075,696 B；新建运行时+完整上下文 +500 KB RSS |
| macOS arm64 | 通过 | 通过，上限生效 | 可执行 842,432 B；+608 KB RSS |
| Windows x64 | 通过 | 通过，上限生效 | 未测 RSS（无 `ps`） |
| Android aarch64（NDK 27.2） | 通过（bindgen） | — | staticlib 24.1 MB（未链接，含全部符号） |
| OpenHarmony aarch64（SDK 5.0.0.71） | 通过（bindgen，需 `-isystem …/aarch64-linux-ohos`） | — | staticlib 23.5 MB |
| iOS 真机 / 模拟器 | 通过（bindgen；模拟器需 `--target=arm64-apple-ios14.0-simulator`） | — | staticlib 17.3 MB |

本机 macOS 对照：空程序 285,624 B，加入引擎后 825,976 B，引擎净增约 540 KB。

staticlib 体积是归档内全部目标文件之和，最终链接进应用并剥离后的增量应接近上面可执行文件的净增量（约 0.5–0.8 MB）。

## 结论

- Rust 1.82、六个目标的交叉编译、内存上限、常驻内存都满足 F5 的前提条件。
- 运行时只在内存中解释脚本，不启动外部进程，store 版可用。
- 需要在主仓库固定 `rquickjs =0.10.0`，移动端构建打开 `bindgen` 并传入上表的 clang 参数。
- 按路线图，F5.1 开工前需要用户确认本结论。
