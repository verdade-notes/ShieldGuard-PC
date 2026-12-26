# 参与贡献

感谢你对 ShieldGuard-PC 感兴趣！

## 开发环境

- Go 1.23+
- Windows 10/11 x64（完整功能）；Linux/macOS 可编译与测试核心逻辑，
  Windows 专属功能（注册表、服务、弹窗枚举等）会走桩实现

```bash
go vet ./...
go build -o shieldguard .
./shieldguard --no-open --port 18765   # 然后浏览器打开 http://127.0.0.1:18765
```

交叉编译 Windows 单文件版：

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -H windowsgui" -o ShieldGuard-PC.exe .
```

## 新增功能墙条目

功能目录在 `features.go`，由数据表生成。请遵守：

1. **不重名**：与现有条目名字不能重复（CI 会检查）；
2. **真执行**：每个功能点下去必须有实际结果，不接受纯菜单占位；
3. **危险操作标记 `danger=true`**：删除、改注册表、改系统设置类操作
   必须二次确认，且不能触碰 `isProtectedPath` 保护的系统路径；
4. **可恢复优先**：能备份/撤销的操作先备份再执行；
5. 说明它实际执行了什么（读了哪个注册表、删了哪个目录、跑了哪条命令）。

## 提交规范

- 一个 PR 只做一件事，标题说明改动；
- 改动核心引擎（查杀/隔离/清理）时，说明测试方法（如 EICAR 流程）；
- 不要提交编译产物（`.exe` 已在 `.gitignore` 中）。
