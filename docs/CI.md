# GitHub Actions 测试（Windows 三平台）

`\.github\workflows\test.yml` 会在每次 push / PR 时跑两件事：

| Job | 机器 | 跑什么 | 大约耗时 |
|---|---|---|---|
| `unit` | `windows-2022`、`windows-2025`、`windows-11-arm` | 编译检查 + 354 个单元测试 + 无界面自检 + 只读命令冒烟 + 体检报告 | 每个 2–4 分钟 |
| `package` | `windows-2022` | 装 PyInstaller → 打命令行版 → 冻结版 `--selftest` → 上传产物 | 3–5 分钟 |

`windows-11-arm` 是 GitHub 的 ARM64 托管运行器（公开仓库 GA 且免费），专门补 ARM64 这一项差异。托管 runner **没有交互式桌面会话**，所以自检要带 `PCCLEAN_SELFTEST_SKIP_GUI=1`，它会跳过窗口构建、只跑扫描/授权/启动项/通知白名单这些逻辑。

## 怎么启用

### 0. 装 git（本机还没装）

```powershell
winget install --id Git.Git -e --source winget
```

装完**重开一个窗口**（新窗口才会读到 PATH）。

### 1. 在 GitHub 新建一个**公开**空仓库

不要勾“Add a README”“Add .gitignore”——本地已经有了，勾了会冲突。仓库名建议就叫 `pcclean`。

### 2. 用脚本一键初始化 + 推送

```powershell
cd D:\软件制作\pcclean
powershell -ExecutionPolicy Bypass -File tools\push_to_github.ps1 `
    -RepoUrl https://github.com/<你的账号>/pcclean.git
```

脚本会做四件事：

1. 检查 git 在不在（不在就直接告诉你装哪条命令）；
2. 跑 `tools\repo_safety.py`——扫描私钥、证书、备份、运行数据，**发现有会被提交的敏感文件就中止**；
3. `git init` / `add` / `commit`（提交者固定为 `PCClean Builder`，不会污染你的全局配置）；
4. `remote add` + `push -u origin main`，第一次推会弹浏览器登录授权。

私有仓库请加 `-AllowPrivate`（或者先删掉 workflow 里的 `windows-11-arm`，它只对公开仓库免费）。

### 3. 想看 Actions

打开仓库的 **Actions** 页，能看到三个 `单元测试 (windows-…)` + 一个 `打包与冻结版自检`。每个 job 末尾的 **Artifacts** 里有 `vm-report-<系统>.txt`。

本机已经初始化并提交（提交号 `0bedada`，跟踪 86 个文件，未包含任何密钥/证书/dist），所以你可以直接跳到第 2 步的脚本；如果你想用自己的账号名和提交信息，删掉 `.git` 重来即可：

```powershell
Remove-Item -Recurse -Force .git
```

> 注意：`.gitignore` 排除了 `dist/`、`build/`、`.build/`、`.audit/`、`.run/`、`.e2e/`、`*.spec`、`tools/certs/`、`tools/license_private.key`，`.gitattributes` 把 `*.bat` 标成二进制（防止 git 把 GBK+CRLF 的批处理文件改坏）。

## 失败了怎么看

- 单元测试失败：日志里会直接给 `FAIL: test_xxx` 与断言差异，和本地 `py -m unittest discover -s tests -v` 一致。
- 自检失败：会打印 `自检失败：<异常类型>: <消息>`，比如缺文件、权限不足。
- 打包失败：多半是 PyInstaller 版本或漏文件，`package` job 的日志里搜 `ERROR`。

## 想跑界面点击怎么办

托管 runner 没有桌面，需要**自托管 runner**：找一台 Windows 机器（可以就是虚拟机），在仓库 Settings → Actions → Runners 里注册，然后在 workflow 里加一个 `runs-on: [self-hosted, windows, gui]` 的 job，跑：

```powershell
py tools\smoke_gui.py
```

这是唯一能自动验证"按钮点得动、窗口不假死"的方式。

## 本地对照清单（push 前自查）

```powershell
py -m compileall -q app.py core tools
py -m unittest discover -s tests -q
$env:PCCLEAN_SELFTEST_SKIP_GUI="1"; py app.py --selftest
py tools\smoke_gui.py
```

四条都过，CI 基本不会红。

