//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

type StartupItem struct {
	Name    string `json:"name"`
	Command string `json:"command"`
	Hive    string `json:"hive"`
	Enabled bool   `json:"enabled"`
}

type InstalledApp struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	Publisher       string `json:"publisher"`
	InstallLocation string `json:"installLocation"`
	UninstallString string `json:"uninstallString"`
	SizeKB          uint32 `json:"sizeKB"`
}

type PopupWindow struct {
	HWND        uintptr `json:"hwnd"`
	Title       string  `json:"title"`
	ClassName   string  `json:"className"`
	PID         uint32  `json:"pid"`
	ProcessName string  `json:"processName"`
	ProcessPath string  `json:"processPath"`
	MatchedRule string  `json:"matchedRule"`
}

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	psapi    = syscall.NewLazyDLL("psapi.dll")
)

func utf16(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

// ------------------------------------------------------------------ system info

func diskUsage(path string) (total, free uint64, ok bool) {
	var freeAvail, totalBytes, totalFree uint64
	r, _, _ := kernel32.NewProc("GetDiskFreeSpaceExW").Call(
		uintptr(unsafe.Pointer(utf16(path))),
		uintptr(unsafe.Pointer(&freeAvail)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFree)))
	return totalBytes, freeAvail, r != 0
}

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func memoryUsage() (total, used uint64, ok bool) {
	var ms memoryStatusEx
	ms.Length = uint32(unsafe.Sizeof(ms))
	r, _, _ := kernel32.NewProc("GlobalMemoryStatusEx").Call(uintptr(unsafe.Pointer(&ms)))
	if r == 0 {
		return 0, 0, false
	}
	return ms.TotalPhys, ms.TotalPhys - ms.AvailPhys, true
}

func isAdmin() bool {
	r, _, _ := shell32.NewProc("IsUserAnAdmin").Call()
	return r != 0
}

func elevateSelf() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	r, _, _ := shell32.NewProc("ShellExecuteW").Call(0,
		uintptr(unsafe.Pointer(utf16("runas"))),
		uintptr(unsafe.Pointer(utf16(exe))),
		uintptr(unsafe.Pointer(utf16("--no-elevate"))),
		0, 1) // SW_SHOWNORMAL
	return r > 32
}

func openAppWindow(url string) {
	// Edge app mode gives a standalone Kingsoft-like window (no address bar).
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
	}
	for _, edge := range candidates {
		if _, err := os.Stat(edge); err == nil {
			exec.Command(edge, "--app="+url, "--window-size=1180,820").Start()
			return
		}
	}
	exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

func removableDrives() []string {
	var out []string
	mask, _, _ := kernel32.NewProc("GetLogicalDrives").Call()
	getType := kernel32.NewProc("GetDriveTypeW")
	for i := 0; i < 26; i++ {
		if mask>>uint(i)&1 == 1 {
			root := string(rune('A'+i)) + `:\`
			t, _, _ := getType.Call(uintptr(unsafe.Pointer(utf16(root))))
			if t == 2 { // DRIVE_REMOVABLE
				out = append(out, root)
			}
		}
	}
	return out
}

// ------------------------------------------------------------------ registry

const (
	hkeyCurrentUser  = 0x80000001
	hkeyLocalMachine = 0x80000002
	keyRead          = 0x20019
	keyWrite         = 0x20006
	regSZ            = 1
	regExpandSZ      = 2
	regDWORD         = 4
)

func regOpen(root uintptr, subkey string, access uintptr) (uintptr, bool) {
	var handle uintptr
	r, _, _ := advapi32.NewProc("RegOpenKeyExW").Call(root,
		uintptr(unsafe.Pointer(utf16(subkey))), 0, access,
		uintptr(unsafe.Pointer(&handle)))
	return handle, r == 0
}

func regClose(handle uintptr) {
	advapi32.NewProc("RegCloseKey").Call(handle)
}

func regEnumValues(handle uintptr) map[string]string {
	values := map[string]string{}
	enum := advapi32.NewProc("RegEnumValueW")
	for i := 0; ; i++ {
		nameBuf := make([]uint16, 512)
		nameLen := uint32(len(nameBuf))
		dataBuf := make([]byte, 8192)
		dataLen := uint32(len(dataBuf))
		var vtype uint32
		r, _, _ := enum.Call(handle, uintptr(i),
			uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&nameLen)),
			0, uintptr(unsafe.Pointer(&vtype)),
			uintptr(unsafe.Pointer(&dataBuf[0])), uintptr(unsafe.Pointer(&dataLen)))
		if r != 0 {
			break
		}
		name := syscall.UTF16ToString(nameBuf[:nameLen])
		if vtype == regSZ || vtype == regExpandSZ {
			u16 := make([]uint16, dataLen/2)
			for j := range u16 {
				u16[j] = uint16(dataBuf[j*2]) | uint16(dataBuf[j*2+1])<<8
			}
			values[name] = syscall.UTF16ToString(u16)
		}
	}
	return values
}

func regEnumSubkeys(handle uintptr) []string {
	var keys []string
	enum := advapi32.NewProc("RegEnumKeyExW")
	for i := 0; ; i++ {
		nameBuf := make([]uint16, 512)
		nameLen := uint32(len(nameBuf))
		r, _, _ := enum.Call(handle, uintptr(i),
			uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&nameLen)),
			0, 0, 0, 0)
		if r != 0 {
			break
		}
		keys = append(keys, syscall.UTF16ToString(nameBuf[:nameLen]))
	}
	return keys
}

func regQueryString(handle uintptr, name string) string {
	dataBuf := make([]byte, 8192)
	dataLen := uint32(len(dataBuf))
	var vtype uint32
	r, _, _ := advapi32.NewProc("RegQueryValueExW").Call(handle,
		uintptr(unsafe.Pointer(utf16(name))), 0,
		uintptr(unsafe.Pointer(&vtype)),
		uintptr(unsafe.Pointer(&dataBuf[0])), uintptr(unsafe.Pointer(&dataLen)))
	if r != 0 || (vtype != regSZ && vtype != regExpandSZ) {
		return ""
	}
	u16 := make([]uint16, dataLen/2)
	for j := range u16 {
		u16[j] = uint16(dataBuf[j*2]) | uint16(dataBuf[j*2+1])<<8
	}
	return syscall.UTF16ToString(u16)
}

func regQueryDWORD(handle uintptr, name string) uint32 {
	var value, vtype uint32
	dataLen := uint32(4)
	r, _, _ := advapi32.NewProc("RegQueryValueExW").Call(handle,
		uintptr(unsafe.Pointer(utf16(name))), 0,
		uintptr(unsafe.Pointer(&vtype)),
		uintptr(unsafe.Pointer(&value)), uintptr(unsafe.Pointer(&dataLen)))
	if r != 0 {
		return 0
	}
	return value
}

func regSetString(handle uintptr, name, value string) bool {
	u16, _ := syscall.UTF16FromString(value)
	r, _, _ := advapi32.NewProc("RegSetValueExW").Call(handle,
		uintptr(unsafe.Pointer(utf16(name))), 0, regSZ,
		uintptr(unsafe.Pointer(&u16[0])), uintptr(len(u16)*2))
	return r == 0
}

func regDeleteValue(handle uintptr, name string) bool {
	r, _, _ := advapi32.NewProc("RegDeleteValueW").Call(handle,
		uintptr(unsafe.Pointer(utf16(name))))
	return r == 0
}

// ------------------------------------------------------------------ startup items

var runKeys = []struct {
	hive string
	root uintptr
	sub  string
}{
	{"HKCU", hkeyCurrentUser, `Software\Microsoft\Windows\CurrentVersion\Run`},
	{"HKLM", hkeyLocalMachine, `Software\Microsoft\Windows\CurrentVersion\Run`},
	{"HKLM_WOW64", hkeyLocalMachine, `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`},
}

const disabledSuffix = "_VerdadeGuardDisabled"

func listStartupItems() []StartupItem {
	items := []StartupItem{}
	for _, rk := range runKeys {
		handle, ok := regOpen(rk.root, rk.sub, keyRead)
		if !ok {
			continue
		}
		for name, cmd := range regEnumValues(handle) {
			enabled := !strings.HasSuffix(name, disabledSuffix)
			items = append(items, StartupItem{
				strings.TrimSuffix(name, disabledSuffix), cmd, rk.hive, enabled})
		}
		regClose(handle)
	}
	return items
}

func setStartupEnabled(item StartupItem, enabled bool) (string, error) {
	for _, rk := range runKeys {
		if rk.hive != item.Hive {
			continue
		}
		handle, ok := regOpen(rk.root, rk.sub, keyRead|keyWrite)
		if !ok {
			return "", fmt.Errorf("打开注册表失败（HKLM 启动项需要管理员权限）")
		}
		defer regClose(handle)
		oldName, newName := item.Name, item.Name+disabledSuffix
		if enabled {
			oldName, newName = newName, oldName
		}
		value := regQueryString(handle, oldName)
		if value == "" {
			value = item.Command
		}
		if !regSetString(handle, newName, value) || !regDeleteValue(handle, oldName) {
			return "", fmt.Errorf("修改启动项失败（可能需要管理员权限）")
		}
		if enabled {
			return "已启用 " + item.Name, nil
		}
		return "已禁用 " + item.Name + "（可随时在本页恢复）", nil
	}
	return "", fmt.Errorf("未知启动项位置: %s", item.Hive)
}

func trimMemory() string {
	// EmptyWorkingSet on every process we can open.
	snapshot, _, _ := kernel32.NewProc("CreateToolhelp32Snapshot").Call(0x2, 0)
	if snapshot == ^uintptr(0) {
		return "内存整理失败"
	}
	defer kernel32.NewProc("CloseHandle").Call(snapshot)
	type processEntry struct {
		Size          uint32
		Usage         uint32
		PID           uint32
		DefaultHeapID uintptr
		ModuleID      uint32
		Threads       uint32
		ParentPID     uint32
		PriorityClass int32
		Flags         uint32
		ExeFile       [260]uint16
	}
	var entry processEntry
	entry.Size = uint32(unsafe.Sizeof(entry))
	trimmed := 0
	first := kernel32.NewProc("Process32FirstW")
	next := kernel32.NewProc("Process32NextW")
	open := kernel32.NewProc("OpenProcess")
	empty := psapi.NewProc("EmptyWorkingSet")
	closeH := kernel32.NewProc("CloseHandle")
	r, _, _ := first.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
	for r != 0 {
		if handle, _, _ := open.Call(0x1F0FFF, 0, uintptr(entry.PID)); handle != 0 {
			if ok, _, _ := empty.Call(handle); ok != 0 {
				trimmed++
			}
			closeH.Call(handle)
		}
		r, _, _ = next.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
	}
	return fmt.Sprintf("已整理 %d 个进程的工作集", trimmed)
}

// ------------------------------------------------------------------ popup windows

var popupTitleKeywords = []string{"广告", "弹窗", "特惠", "限时抢购", "今日推荐",
	"资讯推送", "advertisement", "special offer", "you won", "恭喜中奖"}
var popupClassKeywords = []string{"popup", "adwindow", "traynotify"}

func processPath(pid uint32) string {
	handle, _, _ := kernel32.NewProc("OpenProcess").Call(0x1000, 0, uintptr(pid))
	if handle == 0 {
		return ""
	}
	defer kernel32.NewProc("CloseHandle").Call(handle)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r, _, _ := kernel32.NewProc("QueryFullProcessImageNameW").Call(handle, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

func listPopupWindows() []PopupWindow {
	windows := []PopupWindow{}
	isVisible := user32.NewProc("IsWindowVisible")
	getTextLen := user32.NewProc("GetWindowTextLengthW")
	getText := user32.NewProc("GetWindowTextW")
	getClass := user32.NewProc("GetClassNameW")
	getPID := user32.NewProc("GetWindowThreadProcessId")
	callback := syscall.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
		if r, _, _ := isVisible.Call(hwnd); r == 0 {
			return 1
		}
		length, _, _ := getTextLen.Call(hwnd)
		if length == 0 {
			return 1
		}
		buf := make([]uint16, length+1)
		getText.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), length+1)
		title := strings.TrimSpace(syscall.UTF16ToString(buf))
		if title == "" {
			return 1
		}
		classBuf := make([]uint16, 256)
		getClass.Call(hwnd, uintptr(unsafe.Pointer(&classBuf[0])), 256)
		className := syscall.UTF16ToString(classBuf)
		var pid uint32
		getPID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		path := processPath(pid)
		rule := ""
		lowTitle, lowClass := strings.ToLower(title), strings.ToLower(className)
		for _, kw := range popupTitleKeywords {
			if strings.Contains(lowTitle, strings.ToLower(kw)) {
				rule = "标题含「" + kw + "」"
			}
		}
		if rule == "" {
			for _, kw := range popupClassKeywords {
				if strings.Contains(lowClass, kw) {
					rule = "窗口类含「" + kw + "」"
				}
			}
		}
		windows = append(windows, PopupWindow{hwnd, title, className, pid,
			filepath.Base(path), path, rule})
		return 1
	})
	user32.NewProc("EnumWindows").Call(callback, 0)
	return windows
}

func closeWindow(hwnd uintptr) bool {
	r, _, _ := user32.NewProc("PostMessageW").Call(hwnd, 0x0010, 0, 0) // WM_CLOSE
	return r != 0
}

// ------------------------------------------------------------------ installed apps

func listInstalledApps() []InstalledApp {
	apps := []InstalledApp{}
	seen := map[string]bool{}
	keys := []struct {
		root uintptr
		sub  string
	}{
		{hkeyLocalMachine, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
		{hkeyLocalMachine, `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
		{hkeyCurrentUser, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
	}
	for _, k := range keys {
		handle, ok := regOpen(k.root, k.sub, keyRead)
		if !ok {
			continue
		}
		for _, subName := range regEnumSubkeys(handle) {
			sub, ok := regOpen(handle, subName, keyRead)
			if !ok {
				continue
			}
			name := strings.TrimSpace(regQueryString(sub, "DisplayName"))
			if name != "" && regQueryDWORD(sub, "SystemComponent") != 1 &&
				!seen[strings.ToLower(name)] {
				seen[strings.ToLower(name)] = true
				apps = append(apps, InstalledApp{
					Name: name, Version: regQueryString(sub, "DisplayVersion"),
					Publisher:       regQueryString(sub, "Publisher"),
					InstallLocation: regQueryString(sub, "InstallLocation"),
					UninstallString: regQueryString(sub, "UninstallString"),
					SizeKB:          regQueryDWORD(sub, "EstimatedSize"),
				})
			}
			regClose(sub)
		}
		regClose(handle)
	}
	return apps
}

func uninstallApp(app InstalledApp) (string, error) {
	if app.UninstallString == "" {
		return "", fmt.Errorf("%s 没有登记卸载命令", app.Name)
	}
	cmd := strings.TrimSpace(app.UninstallString)
	var c *exec.Cmd
	if strings.HasPrefix(cmd, `"`) {
		if end := strings.Index(cmd[1:], `"`); end >= 0 {
			exe := cmd[1 : end+1]
			rest := strings.TrimSpace(cmd[end+2:])
			if rest != "" {
				c = exec.Command(exe, strings.Fields(rest)...)
			} else {
				c = exec.Command(exe)
			}
		}
	}
	if c == nil {
		parts := strings.Fields(cmd)
		c = exec.Command(parts[0], parts[1:]...)
	}
	if err := c.Start(); err != nil {
		return "", fmt.Errorf("启动卸载程序失败: %v", err)
	}
	return "已启动 " + app.Name + " 的官方卸载程序，请按其向导完成", nil
}

func findLeftovers(app InstalledApp) []string {
	found := []string{}
	if app.InstallLocation != "" && !isProtectedPath(app.InstallLocation) {
		if _, err := os.Stat(app.InstallLocation); err == nil {
			found = append(found, app.InstallLocation)
		}
	}
	tokens := map[string]bool{}
	for _, t := range strings.FieldsFunc(app.Name+" "+app.Publisher,
		func(r rune) bool { return r == ' ' || r == '-' }) {
		if len(t) >= 4 {
			tokens[strings.ToLower(t)] = true
		}
	}
	for _, base := range []string{os.Getenv("APPDATA"), os.Getenv("LOCALAPPDATA"),
		os.Getenv("ProgramData")} {
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			low := strings.ToLower(e.Name())
			for token := range tokens {
				if strings.Contains(low, token) {
					p := filepath.Join(base, e.Name())
					if !isProtectedPath(p) {
						found = append(found, p)
					}
					break
				}
			}
		}
	}
	return found
}

func setHomepage(url string) (string, error) {
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return "", fmt.Errorf("主页地址需以 http:// 或 https:// 开头")
	}
	handle, ok := regOpen(hkeyCurrentUser,
		`Software\Microsoft\Internet Explorer\Main`, keyWrite)
	if !ok {
		return "", fmt.Errorf("打开注册表失败")
	}
	defer regClose(handle)
	if !regSetString(handle, "Start Page", url) {
		return "", fmt.Errorf("设置主页失败")
	}
	return "主页已锁定为 " + url + "（Chrome/Edge 请在其设置中确认启动页）", nil
}

func pickPath(kind string) (string, error) {
	var script string
	if kind == "folder" {
		script = `Add-Type -AssemblyName System.Windows.Forms;` +
			`$d=New-Object System.Windows.Forms.FolderBrowserDialog;` +
			`if($d.ShowDialog() -eq 'OK'){[Console]::Write($d.SelectedPath)}`
	} else {
		filter := "所有文件 (*.*)|*.*"
		if kind == "exe" {
			filter = "程序 (*.exe)|*.exe|所有文件 (*.*)|*.*"
		}
		script = `Add-Type -AssemblyName System.Windows.Forms;` +
			`$d=New-Object System.Windows.Forms.OpenFileDialog;` +
			`$d.Filter='` + filter + `';` +
			`if($d.ShowDialog() -eq 'OK'){[Console]::Write($d.FileName)}`
	}
	out, err := exec.Command("powershell", "-NoProfile", "-STA", "-Command", script).Output()
	if err != nil {
		return "", fmt.Errorf("打开选择对话框失败")
	}
	path := strings.TrimSpace(string(out))
	if path == "" {
		return "", fmt.Errorf("未选择")
	}
	return path, nil
}

// ------------------------------------------------------------------ feature wall platform

func regRoot(hive string) uintptr {
	switch hive {
	case "HKCU":
		return hkeyCurrentUser
	case "HKCR":
		return 0x80000000
	case "HKU":
		return 0x80000003
	default:
		return hkeyLocalMachine
	}
}

func regReadValue(hive, key, value string) string {
	handle, ok := regOpen(regRoot(hive), key, keyRead)
	if !ok {
		return "注册表键不存在或无权限: " + hive + "\\" + key
	}
	defer regClose(handle)
	if value == "" {
		values := regEnumValues(handle)
		if len(values) == 0 {
			return hive + "\\" + key + " 下无字符串值"
		}
		var lines []string
		for name, v := range values {
			lines = append(lines, name+" = "+v)
		}
		return strings.Join(lines, "\n")
	}
	if s := regQueryString(handle, value); s != "" {
		return value + " = " + s
	}
	if d := regQueryDWORD(handle, value); d != 0 {
		return fmt.Sprintf("%s = %d (0x%X)", value, d, d)
	}
	return value + " 未设置（或值为 0/空）"
}

func regClearValues(hive, key string) string {
	handle, ok := regOpen(regRoot(hive), key, keyRead|keyWrite)
	if !ok {
		return "注册表键不存在或无权限: " + hive + "\\" + key
	}
	defer regClose(handle)
	values := regEnumValues(handle)
	deleted := 0
	for name := range values {
		if regDeleteValue(handle, name) {
			deleted++
		}
	}
	return fmt.Sprintf("已清除 %d 条记录: %s\\%s", deleted, hive, key)
}

func regSetDWORDValue(hive, key, value string, data uint32) string {
	handle, ok := regOpen(regRoot(hive), key, keyWrite)
	if !ok {
		return "打开注册表失败（可能需要管理员权限）: " + hive + "\\" + key
	}
	defer regClose(handle)
	r, _, _ := advapi32.NewProc("RegSetValueExW").Call(handle,
		uintptr(unsafe.Pointer(utf16(value))), 0, regDWORD,
		uintptr(unsafe.Pointer(&data)), 4)
	if r != 0 {
		return "写入失败（可能需要管理员权限）"
	}
	return fmt.Sprintf("已设置 %s\\%s\\%s = %d", hive, key, value, data)
}

func serviceStateText(name string) string {
	out, err := exec.Command("cmd", "/c", "chcp 65001 >nul & sc query "+name).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil && text == "" {
		return "服务 " + name + " 不存在或查询失败"
	}
	if strings.Contains(text, "1060") {
		return "服务 " + name + " 未安装"
	}
	return text
}

func uptimeText() string {
	ms, _, _ := kernel32.NewProc("GetTickCount64").Call()
	d := time.Duration(ms) * time.Millisecond
	return fmt.Sprintf("已开机 %d 天 %d 小时 %d 分钟",
		int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60)
}
