//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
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

func diskUsage(path string) (total, free uint64, ok bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, false
	}
	return st.Blocks * uint64(st.Bsize), st.Bavail * uint64(st.Bsize), true
}

func memoryUsage() (total, used uint64, ok bool) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, false
	}
	var totalKB, availKB uint64
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(f[1], 10, 64)
		if f[0] == "MemTotal:" {
			totalKB = v
		}
		if f[0] == "MemAvailable:" {
			availKB = v
		}
	}
	if totalKB == 0 {
		return 0, 0, false
	}
	return totalKB * 1024, (totalKB - availKB) * 1024, true
}

func isAdmin() bool             { return os.Geteuid() == 0 }
func elevateSelf() bool         { return false }
func removableDrives() []string { return nil }

func openAppWindow(url string) {
	exec.Command("xdg-open", url).Start()
}

func listStartupItems() []StartupItem { return []StartupItem{} }
func setStartupEnabled(item StartupItem, enabled bool) (string, error) {
	return "", fmt.Errorf("仅 Windows 支持启动项管理")
}
func trimMemory() string                { return "已回收本进程内存（非 Windows 跳过系统级整理）" }
func listPopupWindows() []PopupWindow   { return []PopupWindow{} }
func closeWindow(hwnd uintptr) bool     { return false }
func listInstalledApps() []InstalledApp { return []InstalledApp{} }
func uninstallApp(app InstalledApp) (string, error) {
	return "", fmt.Errorf("仅 Windows 支持软件卸载")
}
func findLeftovers(app InstalledApp) []string { return []string{} }
func setHomepage(url string) (string, error) {
	return "", fmt.Errorf("仅 Windows 支持主页锁定")
}
func pickPath(kind string) (string, error) {
	return "", fmt.Errorf("请直接输入路径")
}

func regReadValue(hive, key, value string) string {
	return "仅 Windows 可读取注册表: " + hive + "\\" + key
}
func regClearValues(hive, key string) string {
	return "仅 Windows 可清理注册表: " + hive + "\\" + key
}
func regSetDWORDValue(hive, key, value string, data uint32) string {
	return "仅 Windows 可写入注册表"
}
func serviceStateText(name string) string {
	return "仅 Windows 可查询服务 " + name
}
func uptimeText() string {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return "运行时长不可用"
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return "运行时长不可用"
	}
	seconds, _ := strconv.ParseFloat(fields[0], 64)
	d := time.Duration(seconds) * time.Second
	return fmt.Sprintf("已开机 %d 天 %d 小时 %d 分钟",
		int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60)
}
