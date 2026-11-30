# 官方升级服务：签名发布与一键升级

[返回首页](../README.md) · [客户端获取](clients.md) · [部署指南](deployment.md)

这份文档写给 RokBot 的维护者，讲怎样用自己的签名发布各端安装包、托管到 Cloudflare R2，以及其他人的 Host 怎样只填一个地址就能下载、安装和升级。文末单独列出还没做完的部分。

> [!IMPORTANT]
> 仓库现有的约定是「不分发打过补丁的客户端」：[NOTICE](../NOTICE) 写着 *Generated clients and web client bundles are not distributed*，README、官网、[docs/clients.md](clients.md)、[docs/faq.md](faq.md) 和 `.github/workflows/release.yml` 的注释都按这个约定写，理由是成品安装包含有上游的闭源二进制。公开托管安装包会改变这个约定。本文档和配套工具只提供能力，没有改动上述文字；是否发布、发布前怎样修改这些声明，需要维护者自己决定。

## 整体结构

```
维护者                               Cloudflare R2                        使用者的 Host                  已配对的客户端
构建 + 各平台签名 ──► release-channel build ──► <base>/stable.json ──► 管理页「官方升级服务」──► /local/updates/*（原有通道）
                     （清单签名）                 <base>/releases/…      校验签名、大小、SHA-256        原有的校验与升级流程
```

- 使用者只在自己 Host 的管理页「客户端更新 → 官方升级服务」里填一个地址。Host 读取版本清单，点「全部导入并发布」后把安装包下载到自己的更新目录，已配对的桌面端和安卓按原有流程收到更新。每个安装包旁边还有「下载」链接，用于第一次安装。
- 客户端不需要任何改动：它们仍然只信任自己的 Host。

## 信任模型

升级通道就是远程代码投递通道，所以**地址只决定字节从哪里来，不决定接受谁的字节**：

1. 版本清单用维护者的 ECDSA P-256 私钥签名。Host 只接受 [`host/server/official-channel-keys.mjs`](../host/server/official-channel-keys.mjs) 里列出的公钥签出的清单。这份名单随 Host 代码发布，管理页不能修改。
2. 清单里写着每个安装包的大小和 SHA-256。安装包先下载到私有的临时文件，两项都吻合之后才进入更新目录；不吻合的文件直接删除，不会被发布。
3. 安卓安装包还要求实际签名证书与清单一致；发布工具则要求它是 [`android/release/signing-pin.json`](../android/release/signing-pin.json) 钉住的正式证书。
4. Host 记住每把密钥接受过的最大 `sequence`，更旧的清单即使签名有效也拒绝，防止被换回有问题的旧版本。
5. Host 只从公网 HTTPS 地址取文件，重定向到别的地址同样要过这一关。

因此，把地址填成别人的镜像、DNS 被劫持、或者 bucket 被人改写，都无法让 Host 发布不是维护者签名的安装包。名单为空时功能整体不可用（现在就是这个状态，见下一节第 1 步）。

自己维护分支的人可以在部署配置里设置 `ROKBOT_UPDATE_SERVICE_PUBLIC_KEY`（Base64 SPKI）来信任自己的密钥，`ROKBOT_UPDATE_SERVICE_URL` 可以预置地址。两者都只能通过部署环境设置。

## 升级服务的约定

```
<base>/stable.json                       可变指针：最新版本的签名清单（另有 nightly.json、dogfood.json）
<base>/releases/<release>/release.json   同一份清单，不可变
<base>/releases/<release>/<文件名>        安装包，不可变
```

清单（schema `rokbot-update-channel/v1`）的字段：`track`、`release`、`sequence`（只增不减的整数）、`publishedAt`、`notes`、`artifacts[]` 和 `signature`。每个安装包有 `target`、`platform`、`kind`、`filename`、`path`、`size`、`sha256`、`version`；安卓另有 `packageName`、`versionCode`、`certificateSha256`，iOS 另有 `build`、`bundleId`。

- `path` 都是相对 `<base>` 的路径，整棵目录可以原样搬到别的域名而不用重新签名。
- 签名覆盖的是去掉 `signature` 后按键名排序、无空白的 JSON，前面加一行 schema 名。
- 可用的 `target`：`android-arm64`（apk）、`ios`（ipa）、`darwin-arm64`（dmg、zip）、`win32-x64`（exe、zip）、`linux-x64` 和 `linux-arm64`（deb、tar.gz、appimage）、`web`（zip）。同一 target 有多种文件时，Host 用 exe、dmg、deb 作为升级包，其余只提供下载。
- 切换「最新版」只是覆盖 `stable.json` 这一个小对象。上传工具先传完并核对它引用的全部文件，最后才写指针，所以客户端读不到半截状态。

## 一次性准备

1. **生成清单签名密钥，并把公钥写进仓库。** 私钥只放在发布机上，不进仓库。

   ```bash
   node ci/release-sign.mjs init-manifest-key --key ~/.rokbot-local/release-channel-key.json
   node ci/release-channel.mjs public-key --manifest-key ~/.rokbot-local/release-channel-key.json
   ```

   把第二条命令输出的 `keyId`、`publicKeySpkiBase64`、`addedOn` 填进 `host/server/official-channel-keys.mjs`，随下一个 Host 版本发布。使用者的 Host 更新到这个版本之后才能使用升级服务。这把私钥请离线备份：丢失后只能换新密钥，并等所有 Host 更新。

2. **准备 R2。** 新建一个 bucket，绑定自定义域名并开放公开读取，这个域名（可带路径前缀）就是对外公布的升级服务地址。再创建一个只对该 bucket 有「对象读写」权限的 R2 API 令牌。上传工具从环境变量读取：

   | 变量 | 含义 |
   | --- | --- |
   | `R2_ACCOUNT_ID` | Cloudflare 账号 ID（或用 `R2_ENDPOINT` 直接给出 S3 端点） |
   | `R2_BUCKET` | bucket 名称 |
   | `R2_ACCESS_KEY_ID`、`R2_SECRET_ACCESS_KEY` | R2 API 令牌的 S3 凭据 |

3. **准备各平台的签名身份。** 见下表「需要准备」一列。

## 各平台的签名与现状

| 平台 | 完整签名指什么 | 需要准备 | 现状 |
| --- | --- | --- | --- |
| Android | 用正式 keystore 做 APK v2/v3 签名 | `~/.rokbot-local/android-signing.json`（已有，证书被 `signing-pin.json` 钉住） | 可用。补丁器和发布工具都会拒绝证书不符的 APK |
| macOS | Developer ID 签名 + 安全时间戳 + Hardened Runtime，公证并装订 | Apple Developer Program 账号、Developer ID Application 证书、公证用的 App 专用密码 | 补丁器新增 `--secure-timestamp`；打 DMG、公证、装订按下文命令手动执行；发布工具用 `--require-notarized` 把关。**没有用真实证书跑过** |
| Windows | 主程序、安装器和卸载器都有 Authenticode 签名 | OV/EV 代码签名证书或 Azure Trusted Signing | **未完成**，见「还没做完的部分」。目前只能发布未签名的安装包 |
| Linux | 系统层面没有强制的代码签名 | 无 | 可用。完整性由清单签名和 SHA-256 保证 |
| iOS | App Store、TestFlight、Ad Hoc 或企业签名 | 见下文 | 只能发布待重签名的 IPA，做不到任意用户一键安装 |
| 网页版 | 无 | 无 | 发布工具支持；Host 一侧的导入没有自动化测试覆盖 |

**iOS 的硬限制。** 苹果不允许在 App Store、TestFlight、Ad Hoc（每年最多 100 台登记设备）和企业签名之外向任意用户安装应用，打过补丁的第三方应用也过不了审核。现实可行的做法是发布补丁器生成的 `RokBot-Local-resignable.ipa`，使用者通过 AltStore / SideStore 用自己的 Apple ID 重签名安装。Host 导入后会照常生成 AltStore / SideStore 源；`itms-services` 链接只对已经签好名的 IPA 有效。

**安卓覆盖升级的前提。** 系统只允许同一证书的安装包覆盖安装。之前装过自己用 `--dev-signing` 打的包的设备，要先卸载再安装正式包；对话和 Bot 都在 Host 上，不受影响。

## 发布一次

下面以桌面端 `1.3.6`、发布编号 `2026.12.05` 为例，所有命令在仓库根目录运行。

```bash
# Android：需要正式 keystore，--rokbot-build 每次递增
node android/release/patch-android.mjs --input-apk <原版.xapk> --rokbot-build 16 \
  --output-apk dist/android/RokBotLocal-1.26.0-rokbot.16-android.apk

# macOS：Developer ID 签名，再打 DMG、公证、装订
node mac/patchers/desktop/patch.mjs --app-version 1.3.6 --output dist/mac/RokBot.app \
  --identity "Developer ID Application: <名称> (<TEAMID>)" --secure-timestamp
hdiutil create -volname RokBot -srcfolder dist/mac/RokBot.app -ov -format UDZO dist/mac/RokBotLocal-1.3.6-arm64.dmg
codesign --force --sign "Developer ID Application: <名称> (<TEAMID>)" --timestamp dist/mac/RokBotLocal-1.3.6-arm64.dmg
xcrun notarytool submit dist/mac/RokBotLocal-1.3.6-arm64.dmg --keychain-profile rokbot-notary --wait
xcrun stapler staple dist/mac/RokBotLocal-1.3.6-arm64.dmg

# Windows（在 Windows 上）、Linux、网页版
node windows/patchers/desktop/patch.mjs --app-version 1.3.6
node linux/patchers/desktop/patch.mjs --arch x64 --app-version 1.3.6
node linux/patchers/desktop/patch.mjs --arch arm64 --app-version 1.3.6
node web/patchers/patch.mjs --app-version 1.3.6
```

公证凭据只需保存一次：`xcrun notarytool store-credentials rokbot-notary --apple-id <Apple ID> --team-id <TEAMID>`，App 专用密码在提示时输入，不要写在命令行里。

然后生成、核对并上传：

```bash
node ci/release-channel.mjs build --release 2026.12.05 --out dist/channel \
  --manifest-key ~/.rokbot-local/release-channel-key.json --require-notarized --notes-file <更新说明.txt> \
  --artifact target=android-arm64,file=dist/android/RokBotLocal-1.26.0-rokbot.16-android.apk \
  --artifact target=darwin-arm64,file=dist/mac/RokBotLocal-1.3.6-arm64.dmg,version=1.3.6 \
  --artifact target=win32-x64,file=windows/output/RokBotLocal-1.3.6-x64-Setup.exe,version=1.3.6 \
  --artifact target=linux-x64,file=linux/output/RokBotLocal-1.3.6-linux-x64.deb,version=1.3.6 \
  --artifact target=linux-arm64,file=linux/output/RokBotLocal-1.3.6-linux-arm64.deb,version=1.3.6 \
  --artifact target=web,file=web/output/RokBotLocal-web-1.3.6.zip,version=1.3.6

node ci/release-channel.mjs verify --dir dist/channel     # 用仓库里钉住的公钥核对签名和每个文件
node ci/release-channel.mjs upload --dir dist/channel     # 空跑：只列出将要上传的对象
node ci/release-channel.mjs upload --dir dist/channel --publish
```

- 上面的输出路径是示例，文件名以各补丁器实际生成的为准。
- 安卓的版本号、包名和证书从 APK 读取；其余平台用 `version=` 给出，iOS 还要 `build=` 和 `bundleId=`。更新说明不超过 8192 个字符。
- `--require-notarized` 会对每个 DMG 运行 `xcrun stapler validate` 和 `spctl`，没有公证装订就停止。
- `verify` 和 `upload` 默认只信任仓库里钉住的公钥，所以 Host 不会接受的东西传不上去。
- 已发布的文件不可变：同一个 `--release` 下内容变了，构建和上传都会拒绝，请换一个发布编号。指针只能向前移动；确实要退回旧版本时，用更大的 `--sequence` 重新发布那一版，或显式加 `--allow-rollback`。
- 文件名只能用 ASCII 字母、数字、点、短横线和下划线。

## 使用者怎样用

1. 把 Host 更新到带有维护者公钥的版本。
2. 打开管理页「客户端更新」，在「官方升级服务」里填入维护者公布的地址，点「保存并检查」。
3. 列表里是最新正式版的各端安装包：「下载」用于第一次安装；点「全部导入并发布」（或单个安装包的「导入并发布」），已配对的设备就会收到更新。

维护者发布新版本后，回到这一页再点一次「保存并检查」和「全部导入并发布」即可。

## 还没做完的部分

- **Windows 签名。** 安装器从文件末尾读取载荷的定位信息（`windows/installer/main.go` 的 `readPayload`），而 Authenticode 签名会在文件末尾追加证书表，签名后的 `Setup.exe` 会找不到载荷而无法安装。要做完整签名，需要：让安装器在证书表之前定位载荷并重新编译内置的安装器；让补丁器在打包前对主程序签名；处理安装器释放出的卸载器的签名。这些要在 Windows 和 Go 工具链上完成并测试，这次没有做。
- **macOS 公证没有实测。** `--secure-timestamp` 和上面的公证命令是按苹果的要求写的，但没有用真实的 Developer ID 证书跑过，第一次发布时请留意公证日志。另外，Developer ID 签名的应用经应用内升级后的表现（`mac/clients/desktop/mac-install.mjs`）也需要用正式包验证一次。
- **没有 CI 流水线。** 正式 keystore、安卓和 iOS 的原版安装包、Developer ID 证书都只在发布机上，所以流程按本地执行设计，没有新增 GitHub Actions 工作流。
- **增量更新。** 从升级服务导入的版本目前只发布完整安装包，不生成增量补丁。
- **不会自动检查。** Host 不会定时检查升级服务，由管理员手动触发。
- **用户文档没有改。** README、官网和 [docs/clients.md](clients.md) 仍然只介绍自行构建。升级服务上线、地址确定之后，需要在这些地方加上下载入口和上面「使用者怎样用」的三步，并处理文首提到的分发声明。
