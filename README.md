# Gemini Desktop 代理补丁

`patch_gemini_proxy.py` 让 Gemini Desktop 使用本机 Clash Verge 的混合端口。代理地址从开始菜单快捷方式的 `--proxy-server=` 读取，不写进程序。

它做两件事：

- 窗口流量：`app.asar` 里有一处黑名单会拒绝 `--proxy-server`。脚本把那一个字符串改成等长的 `proxy-servex`，并更新 `Gemini.exe` 里对应的校验。
- 原生登录：没有系统代理时，换 token 的请求会把 `CURLOPT_NOPROXY` 设成 `*`，于是直连 Google 并超时。脚本拦住这一次调用。进程命令行里有 `--proxy-server=` 时，把该地址（保留 `http://` 或 `socks5://`）设给这次请求，并把 `*` 换成程序里已有的 `localhost,127.0.0.1`。没有这个参数时不改。

脚本不打开 Clash TUN，不打开 Windows 系统代理，不把 `HTTP_PROXY` 写进用户或系统环境变量。也不改快捷方式、开机自启动，以及名字以 `.bak-before-proxy` 结尾的备份。

当前补丁对应 Gemini Desktop 1.28.1（Electron 45.7.0）。1.28.1 的 `gemini_native.node` 布局有变化：`WinHttpGetIEProxyConfigForCurrentUser` 的调用点只剩 1 处，`.text` 尾部只剩 59 字节 `0xCC`。现在把 302 字节 stub 放进 `malloc_h` 尾部（原 316 字节空闲），把 56 字节 apply 与 30 字节 UTF-16 特征串放进 `google_i` 尾部（原 231 字节空闲）。旧 1.27.4 的布局不再支持。

下面的测试环境记录的是 1.27.4；1.28.1 的 `--test` 三种命令行和打补丁幂等性已在 2026-12-18 验证。

## 测试环境（1.27.4）

2026-12-17 实测通过的环境：

- 系统：Windows，终端是 PowerShell 7。
- Python 3.12，已安装 capstone。没有用 pefile、keystone 或 nasm。
- Gemini Desktop 1.27.4，Electron 45.6.1。
- Clash Verge Rev（verge-mihomo），混合端口，规则模式是 global。TUN 关闭，Windows 系统代理关闭。
- 当天快捷方式传入的是 `--proxy-server=http://127.0.0.1:7777`，另加 `--proxy-bypass-list=localhost;127.0.0.1;<local>`。脚本不把这个地址写进程序。直连 Google 会超时；经该混合端口访问 `https://www.google.com/generate_204` 约 0.3 秒返回 204。

测过两层：

- `--test` 在 `gemini_native.node` 的副本上调用钩子，不跑真的网络请求。三条命令行：上面的 `http://127.0.0.1:7777`、一条 `socks5://10.1.2.3:9050`，以及没有 `--proxy-server`。
- 真机登录：开始菜单快捷方式启动后点「登录」。换 token 在 1 秒内收到 HTTP 200，日志是 `startNewOAuth callback 0`。

没有测开机自启动。那条启动没有 `--proxy-server`，窗口和换 token 都会直连。

## 平时怎么打开

补丁打进安装目录之后会留在那里。关掉 Gemini 不用再跑脚本。

用开始菜单里的 **Gemini** 打开。那个快捷方式会带上 `--proxy-server=`，窗口和换 token 都走代理。

开机自启动走 `GeminiAppLauncher.exe`，没有这个参数。从那里打开会直连。

这个 Python 脚本只打补丁，不启动 Gemini。

## 什么时候再跑

Gemini 更新会换掉整个 `app-*` 目录，两处补丁一起丢。更新并完全退出 Gemini 之后，再运行一次脚本。

脚本按特征找位置。小版本通常还能对上，再跑一次字节不变。对不上时脚本会停下来并说明找不到，不会改文件。那种情况需要改脚本，细节在 `HANDOFF.md`。

## 用法

先完全退出 Gemini 和 GeminiAppLauncher。在仓库目录里用已安装 capstone 的 Python 3.12：

```powershell
python patch_gemini_proxy.py
```

它会自己找到 `%LOCALAPPDATA%\Google\Gemini\app-*\` 里版本最高的那一份。Gemini 还在运行时会拒绝写入，因为 `gemini_native.node` 被锁住。

| 参数 | 作用 |
| --- | --- |
| （无） | 给当前安装打补丁。窗口补丁已经在时，不会再改 `app.asar` 和 `Gemini.exe`。 |
| `--check` | 只打印会改哪里，不写文件。 |
| `--skip-asar` | 只处理 `gemini_native.node`。 |
| `--node 路径` | 打这一份副本，不碰安装目录。可以在 Gemini 开着时用。路径以 `.bak-before-proxy` 结尾会拒绝。 |
| `--test` | 打完后在副本上调用钩子。测快捷方式那种 `http://...`、一条 `socks5://...`，以及没有 `--proxy-server`。只改测试进程的内存。不要对正在使用的安装文件加 `--test`。 |

示例：

```powershell
python patch_gemini_proxy.py --check
python patch_gemini_proxy.py --node $env:TEMP\gemini_native.node --test
```

## 相关文件

- 安装目录：`%LOCALAPPDATA%\Google\Gemini\app-1.27.4\`
- 原生模块：`resources\app.asar.unpacked\src\gemini_native.node`
- 改前备份：同目录下的 `app.asar.bak-before-proxy`、`Gemini.exe.bak-before-proxy`、`gemini_native.node.bak-before-proxy`。不要用它们覆盖当前文件，除非整份回滚。
- 日志：`%LOCALAPPDATA%\Google\Gemini\logs\gemini.log`
- 开始菜单快捷方式：`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Gemini.lnk`
- 实现记录：`HANDOFF.md`

登录走通时，日志里换 token 之后很快出现 HTTP 200，以及 `startNewOAuth callback 0`。大约 6 秒后的 `curl code 28` 表示这次请求没有走代理。
