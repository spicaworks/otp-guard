[English](README.md) | 简体中文

# OTP Guard — 验证码防误存密码（Chrome 扩展）

![Manifest V3](https://img.shields.io/badge/Manifest-V3-2563eb)
![Zero Network](https://img.shields.io/badge/Network%20Permissions-None-16a34a)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-0f766e)
![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b)

一个免打包、零外部依赖、零联网权限的本地 Chrome Manifest V3 扩展，用于自动识别网页中的短信、邮箱、动态口令（2FA/TOTP）、图形及分格验证码输入框，注入 `autocomplete="one-time-code"` 并可选将误设为 `type="password"` 的验证码框转为明文，从而阻断 Chrome 密码管理器将验证码误存或覆盖真实密码。

---

## 快速安装（3 步生效）

1. 在 Chrome 地址栏输入 `chrome://extensions` 并回车；
2. 打开页面右上角的 **「开发者模式」** 开关；
3. 点击左上角 **「加载已解压的扩展程序」**，选择克隆后的仓库根目录（或从 Releases 下载 ZIP 解压后的文件夹）。

> 提示：已经提前打开的网页请手动刷新一次，扩展脚本即会立即生效。

---

## 本地自测（使用 `test-fixture.html`）

1. 在 `chrome://extensions` 找到 **OTP Guard — 验证码防误存密码**，点击 **「详情」**；
2. 向下滚动并勾选开启 **「允许访问文件网址」**；
3. 用 Chrome 打开本目录下的 `test-fixture.html`；
4. 页面顶部的 **实时状态监测面板** 会列出 8 类典型场景（短信密文验证码、图形验证码、6 格分格 OTP、6 位支付密码、SPA 异步弹窗、Open Shadow DOM 2FA、邀请码/优惠码及匿名输入框）的检测结果与误伤校验结论；
5. 点击浏览器右上角扩展图标，可体验 **「页面高亮显示已保护输入框」** 与 **「手动点选当前页验证码框」**（测试场景 8 的匿名输入框）。

---

## 核心功能说明

- **多信号智能识别**：结合中英文验证码关键词（含驼峰拆词如 `smsCode`、`verifyCode`）、邻近「获取验证码 / 重发 / 倒计时」按钮、邻近图形验证码图片与「换一张」控件、4~8 格独立 `maxlength="1"` 分格输入控件等综合判定。
- **零误伤红线保护**：对真实登录密码、6 位纯数字/分格支付密码、交易密码、手机号、邮箱、用户名、银行卡、CVV、邀请码、优惠码、邮编等字段做了严格排斥，不会误改普通密码框。
- **动态弹窗与 Shadow DOM 支持**：通过 `MutationObserver` 自动捕获 SPA 登录弹窗及 open Shadow DOM 内的验证码输入框，并防止前端框架重渲染覆盖 `autocomplete="one-time-code"`。
- **密文验证码自动转明文**：针对少数把短信验证码错误写成 `type="password"` 的网站，默认在高置信度确认不是支付/登录密码的前提下自动转为 `type="text"`（可在扩展弹窗中一键关闭）。
- **单站暂停与手动点选**：支持针对特定站点一键暂停保护；遇到极特殊无任何提示属性的验证码框，可通过弹窗里的「手动点选当前页验证码框」永久记录该站点的 CSS 选择器规则。

---

## 隐私与权限承诺

- **最小权限原则**：`manifest.json` 仅声明 `storage`（本地保存开关与单站自定义选择器）和 `activeTab`（弹窗点击时获取当前标签页信息），**无任何网络访问或跨域宿主权限**。
- **纯本地零外联**：源码不含任何 `fetch`、`XMLHttpRequest`、`WebSocket` 或第三方 CDN 请求（自动化测试强制门禁校验）。
- **绝不读取输入值**：检测与弹窗报告仅基于字段标签和属性元数据，永不读取或传输你在输入框中输入的任何内容。

---

## 运行单元测试

需要 Node.js 20+（零 npm 依赖）：

```bash
node --test tests/detector.test.mjs
```

---

## 构建发布包

使用 Python 3 纯标准库脚本生成可分发 / 可上传 Chrome Web Store 的精简扩展压缩包：

```bash
python scripts/package_release.py
```

脚本仅按白名单打包 `manifest.json`、`icons/`、`popup/`、`src/`，输出至 `dist/otp-guard-v<version>.zip`，并自动执行包结构与敏感路径校验。

---

## 极少数顽固站点的兜底建议

如果遇到极个别网站被 Chrome 服务端众包模型强行打标为密码框，或把验证码封装在 closed Shadow DOM 中：
1. 在扩展弹窗点击 **「复制 Chrome 密码设置地址」**，粘贴到地址栏打开 `chrome://password-manager/settings`；
2. 对本身不支持密码、仅使用验证码登录的站点，将其添加到 **「拒绝保存密码的网站」**；
3. 在 `chrome://password-manager/passwords` 中搜索并清理此前已误存的 4~6 位数字旧记录。

---

## 开源许可

本项目基于 [MIT License](LICENSE) 开源。
