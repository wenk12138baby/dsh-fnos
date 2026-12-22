# dsh-fnos

把 **DeepSeek Harness (dsh)** 打包成 **飞牛 fnOS** 应用，并修复官方包在飞牛上白屏的问题。

**当前版本：`0.3.0-rc.4-5114`**（内置 dsh `0.3.0-rc.4`）

---

## 这个仓库解决什么问题

官方提供的 dsh fpk 在飞牛上装好后**打开是白屏**。原因是网关代理层有三处不适配：

| 问题 | 现象 | 原因 |
|---|---|---|
| ① Cookie 的 Host 绑定 | 静态资源 401 | 启动令牌换到的 cookie 绑在 `Host: 127.0.0.1`，浏览器带的是 NAS 的 Host（如 `<NAS-IP>:3080`），签名校验直接拒绝 |
| ② gzip 未解压就改写 | `<base href>` 没被替换 | 上游响应是 gzip，代理直接在压缩字节上做字符串替换，等于没改 |
| ③ 相对资源前缀替换错误 | 所有 JS/CSS 404 | `"./${p}"` 被替换成 `".${p}"`，丢掉了斜杠 |

修好这三处后，飞牛桌面里点开应用即可正常使用。

详细排查过程见 [`patches/排查报告.md`](patches/排查报告.md)。

### 0.3 适配

- 0.3 前端把客户端插件合并成一个 `plugins/??...` 响应，网关缓冲上限从 8 MB 提到 32 MB
- 0.3 的 Node 要求为 `^24.22.3 || >=26.13.1`（**25.x 不支持**）；启动脚本会自动选择满足要求的 Node
- 0.3 账号登录 RPC 信封变化已适配；`fnos_system_info / fnos_list_apps / fnos_storage` 三个工具与附件 fsync 补丁在 0.3 下继续生效
- 0.3 启动时会**跳过与 0.3 不兼容的第三方插件**（应用照常启动，插件页显示「未运行 / 不兼容」）；把插件更新到兼容版本并重启即可恢复

---

## 目录结构

```
gateway/server.mjs          网关：反向代理 + 令牌转发 + 响应改写
scripts/detect-node.sh      启动时探测可用的 Node（飞牛自带 nodejs_v24）
config/privilege            应用权限声明
config/resource             资源配置
ui/config                   飞牛桌面入口配置
ui/images/                  应用图标
patches/proxy.js            修复后的代理实现（与 server.mjs 同源，单独留档便于对比）
patches/排查报告.md         三个问题的定位过程与验证方法
docs/使用说明.txt           面向使用者的简明说明
docs/DeepSeek-Harness-使用教程.md   图文教程
docs/images/                教程配图
```

> **可安装的 fpk 在 [Releases](https://github.com/wenk12138baby/dsh-fnos/releases) 里**，
> 不放在仓库中（约 228 MB，超出常规仓库文件的合理体积）。

---

## 安装

1. 到 [Releases](https://github.com/wenk12138baby/dsh-fnos/releases/tag/v0.3.0-rc.4-b5114) 下载 `DeepSeekHarness-0.3.0-rc.4-fnos-5114-x86.fpk`
2. 飞牛 → 应用中心 → 手动安装 → 选择该文件
3. 未签名包会弹「未经验证应用安全提示」→ 点「继续安装」
4. 装完在桌面点击图标

**首次启动需要 3-5 分钟初始化服务，期间窗口白屏属正常，请耐心等待。**

> 需要 Node.js v24（0.3 要求 **24.22.3 及以上**，或 26.13.1 及以上；飞牛应用中心的 Node.js v24 满足要求，未安装时应用中心会自动提示）。

**直链：**

```
https://github.com/wenk12138baby/dsh-fnos/releases/download/v0.3.0-rc.4-b5114/DeepSeekHarness-0.3.0-rc.4-fnos-5114-x86.fpk
```

**校验：**

| 项 | 值 |
|---|---|
| 大小 | 238,651,632 字节（227.6 MB） |
| SHA256 | `00d491ba69fed174b141f9dbfed859ccef9972c23f144460fa8fd273ad48a28b` |

```bash
# 下载后校验
sha256sum DeepSeekHarness-0.3.0-rc.4-fnos-5114-x86.fpk
```

---

## 首次使用

装好后打开应用：

1. 点**左侧边栏底部**的「注意事项」，里面提供 **跨设备访问链接**（手机/平板/另一台电脑直接用）、**访问令牌** 和 **DeepSeek 账号登录**入口
2. 也可以手动获取令牌：
   ```bash
   grep -o 'token=[A-Za-z0-9_-]*' /vol*/@appdata/DeepSeekHarness/gateway.log | tail -1
   ```
   然后用带令牌的地址访问：`http://<NAS地址>:3080/?token=<上一步拿到的令牌>`
3. 在设置里配置模型提供商（DeepSeek API Key，或安装其他模型插件）

> DeepSeek 账号登录需要手动粘贴一次回调地址：点「开始登录」→ 授权 → 复制打不开的地址栏 → 粘贴 → 完成登录。也可以直接在设置里配置 API Key。

详细步骤见 [docs/使用说明.txt](docs/使用说明.txt)。

---

## 已知问题

| 现象 | 处理 |
|---|---|
| 页面提示「authentication required」 | 访问地址缺 `?token=`，按上面第 2 步补上 |
| 端口 3080 / 13080 被占用 | 卸载后残留进程未退出：`sudo fuser -k -n tcp 3080` / `13080` |
| 应用图标显示异常 | 确认 `ui/images/icon_256.png` 与 `icon_64.png` 都在 |
| 升级 0.3 后插件显示「未运行 / 不兼容」 | 0.3 会跳过不兼容插件（不影响应用启动）；更新插件后重启，例如 `dsh-mnemon` → 0.5.72+、`dsh-connect-workbuddy` → 5.42+、`dshmarket` → 1.88.8+ |
| 0.3 下第三方插件资源 404（如 `/dsh-whale/image.png`） | 插件使用根绝对路径，而 0.3 合并插件包不再改写；等插件作者改为相对路径，或在插件客户端里把路径改成相对路径 |

---

## 系统影响

- 安装位置：`/vol*/@appcenter/DeepSeekHarness`
- 数据目录：`/vol*/@apphome/DeepSeekHarness`（用户配置、会话）
- 运行目录：`/vol*/@appdata/DeepSeekHarness`（日志、pid）
- **不会修改系统文件**；卸载时可选保留或删除用户数据

---

## 版本对应

| dsh 版本 | 本仓库版本 | 说明 |
|---|---|---|
| 0.3.0-rc.4 | 0.3.0-rc.4-5114 | 当前版本，内核大版本升级 |
| 0.2.2-rc.5 | 0.2.2-rc.5-5113 | 上一版 |
| 0.2.1-rc.2 | 0.2.1-rc.2 | 已修复白屏 |

---

## 许可证

MIT（见 [LICENSE](LICENSE)）。DeepSeek Harness 本身版权归其原作者所有，本项目仅做飞牛 fnOS 封装与适配。
