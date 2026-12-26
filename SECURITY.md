# 安全政策

ShieldGuard-PC 会执行清理、隔离、注册表修改、防火墙规则等敏感操作，
我们认真对待每一个安全问题。

## 报告漏洞

请**不要**直接公开提 Issue。通过 GitHub 的
[Private vulnerability reporting](../../security/advisories/new)
私下报告，或联系仓库维护者。

报告时请包含：影响版本、复现步骤、预期与实际行为、可能的危害。

## 设计底线

- 系统受保护路径（System32 / SysWOW64 / WinSxS / Boot / EFI 等）
  在清理、隔离、粉碎中硬编码拒绝；
- 查杀不自动删除，危险操作需用户确认；
- 本地服务只监听 127.0.0.1，不上传数据；
- 不禁用或修改 Windows Defender 与第三方安全软件。

绕过以上任何一条的报告都会被优先处理。
