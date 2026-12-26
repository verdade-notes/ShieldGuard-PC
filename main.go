// ShieldGuard-PC single-file edition.
//
// One .exe, no installer, no Python, no dependencies: the Kingsoft-style
// UI is embedded in the binary and served on 127.0.0.1, opened in an
// Edge app window (falls back to the default browser). All engines —
// scanner, quarantine, junk cleaner, startup manager, popup blocker,
// firewall, app manager, toolbox, realtime guard — live in this file
// plus the platform_*.go syscall layer.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed ui.html
var uiHTML []byte

// ------------------------------------------------------------------ state

type QuarantineRecord struct {
	ID            string `json:"id"`
	OriginalPath  string `json:"originalPath"`
	VaultPath     string `json:"vaultPath"`
	SHA256        string `json:"sha256"`
	ThreatName    string `json:"threatName"`
	Size          int64  `json:"size"`
	QuarantinedAt string `json:"quarantinedAt"`
}

type TrustRecord struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	AddedAt string `json:"addedAt"`
}

type Store struct {
	Quarantine []QuarantineRecord `json:"quarantine"`
	Whitelist  []TrustRecord      `json:"whitelist"`
}

type Threat struct {
	Path      string `json:"path"`
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Protected bool   `json:"protected"`
	Detail    string `json:"detail"`
}

type JunkItem struct {
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	Category string `json:"category"`
}

type Alert struct {
	Time string `json:"time"`
	Text string `json:"text"`
}

var (
	mu          sync.Mutex
	store       Store
	lastJunk    []JunkItem
	alerts      []Alert
	guardOn     bool
	guardStop   = make(chan struct{})
	popupAutoOn bool
	popupStop   = make(chan struct{})
)

func appDataDir() string {
	var base string
	if runtime.GOOS == "windows" {
		base = os.Getenv("LOCALAPPDATA")
		if base == "" {
			home, _ := os.UserHomeDir()
			base = filepath.Join(home, "AppData", "Local")
		}
	} else {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".local", "share")
	}
	dir := filepath.Join(base, "ShieldGuard-PC")
	os.MkdirAll(filepath.Join(dir, "vault"), 0o755)
	return dir
}

func storePath() string { return filepath.Join(appDataDir(), "store.json") }

func loadStore() {
	data, err := os.ReadFile(storePath())
	if err == nil {
		json.Unmarshal(data, &store)
	}
	if store.Quarantine == nil {
		store.Quarantine = []QuarantineRecord{}
	}
	if store.Whitelist == nil {
		store.Whitelist = []TrustRecord{}
	}
}

func saveStore() {
	data, _ := json.MarshalIndent(store, "", "  ")
	os.WriteFile(storePath(), data, 0o644)
}

func addAlert(text string) {
	mu.Lock()
	defer mu.Unlock()
	alerts = append([]Alert{{time.Now().Format("15:04:05"), text}}, alerts...)
	if len(alerts) > 50 {
		alerts = alerts[:50]
	}
}

// ------------------------------------------------------------------ safety

func isProtectedPath(p string) bool {
	n := strings.ToLower(strings.ReplaceAll(p, "\\", "/"))
	if runtime.GOOS == "windows" {
		windir := strings.ToLower(strings.ReplaceAll(os.Getenv("WINDIR"), "\\", "/"))
		if windir == "" {
			windir = "c:/windows"
		}
		prefixes := []string{
			windir + "/system32", windir + "/syswow64", windir + "/winsxs",
			windir + "/boot", windir + "/servicing",
			"c:/boot", "c:/efi", "c:/recovery", "c:/system volume information",
		}
		for _, pre := range prefixes {
			if n == pre || strings.HasPrefix(n, pre+"/") {
				return true
			}
		}
		return len(n) <= 3 && strings.Contains(n, ":")
	}
	for _, pre := range []string{"/usr", "/etc", "/bin", "/sbin", "/boot", "/sys", "/proc", "/dev"} {
		if n == pre || strings.HasPrefix(n, pre+"/") {
			return true
		}
	}
	return n == "" || n == "/"
}

func humanSize(n float64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	i := 0
	for math.Abs(n) >= 1024 && i < len(units)-1 {
		n /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d B", int64(n))
	}
	return fmt.Sprintf("%.1f %s", n, units[i])
}

func sha256Of(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

var vaultKey = []byte("ShieldGuardVault-v1")

func xorCopy(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	buf := make([]byte, 256*1024)
	offset := 0
	for {
		n, rerr := in.Read(buf)
		for i := 0; i < n; i++ {
			buf[i] ^= vaultKey[(offset+i)%len(vaultKey)]
		}
		offset += n
		if n > 0 {
			if _, werr := out.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func isTrusted(path, digest string) bool {
	mu.Lock()
	defer mu.Unlock()
	for _, t := range store.Whitelist {
		if t.Path == path || (digest != "" && t.SHA256 == digest) {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------ scanner

var eicarString = append([]byte("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR"),
	[]byte("-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")...)

const eicarSHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

var blocklist = map[string]string{eicarSHA256: "EICAR-Test-File"}

var suspiciousExts = map[string]bool{
	".exe": true, ".dll": true, ".scr": true, ".com": true, ".bat": true,
	".cmd": true, ".ps1": true, ".vbs": true, ".js": true, ".jse": true,
	".wsf": true, ".hta": true, ".jar": true, ".msi": true, ".sys": true,
	".ocx": true, ".cpl": true, ".inf": true, ".lnk": true,
}

var scriptPatterns = [][2]string{
	{"powershell -enc", "Encoded PowerShell"},
	{"powershell.exe -windowstyle hidden", "Hidden PowerShell"},
	{"downloadstring", "PowerShell 下载木马特征"},
	{"wscript.shell", "WScript.Shell 脚本执行"},
	{"msxml2.xmlhttp", "脚本联网下载"},
	{"adodb.stream", "脚本释放二进制"},
	{"certutil -urlcache", "certutil 下载滥用"},
	{"bitsadmin /transfer", "BITS 下载滥用"},
	{"invoke-expression", "PowerShell 动态执行"},
	{"virtualallocex", "进程注入特征 VirtualAllocEx"},
	{"createremotethread", "进程注入特征 CreateRemoteThread"},
}

func entropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	e := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			e -= p * math.Log2(p)
		}
	}
	return e
}

func scanFile(path string) *Threat {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() > 256*1024*1024 {
		return nil
	}
	digest, err := sha256Of(path)
	if err != nil || isTrusted(path, digest) {
		return nil
	}
	protected := isProtectedPath(path)
	mk := func(name, sev, detail string) *Threat {
		return &Threat{path, name, sev, digest, info.Size(), protected, detail}
	}
	if name, ok := blocklist[digest]; ok {
		return mk(name, "high", "SHA-256 命中已知威胁库")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	head := make([]byte, 1024*1024)
	n, _ := f.Read(head)
	f.Close()
	head = head[:n]
	if strings.Contains(string(head), string(eicarString)) {
		return mk("EICAR-Test-File", "high", "EICAR 标准测试串（无害，验证查杀流程）")
	}
	ext := strings.ToLower(filepath.Ext(path))
	low := strings.ToLower(string(head))
	// Injection APIs only count together (single import is common in legit tools).
	if strings.Contains(low, "virtualallocex") && strings.Contains(low, "writeprocessmemory") &&
		strings.Contains(low, "createremotethread") {
		return mk("Heuristic:Process-Injection", "medium", "同时具备远程内存分配/写入/线程创建特征")
	}
	for _, pat := range scriptPatterns[:9] {
		if strings.Contains(low, pat[0]) && (suspiciousExts[ext] || ext == ".txt" || ext == "") {
			return mk("Heuristic:"+pat[1], "medium", "脚本行为特征命中，建议人工确认")
		}
	}
	if len(head) >= 2 && head[0] == 'M' && head[1] == 'Z' && info.Size() > 4096 {
		base := filepath.Base(path)
		stem := strings.TrimSuffix(base, filepath.Ext(base))
		if inner := strings.ToLower(filepath.Ext(stem)); suspiciousExts[ext] &&
			map[string]bool{".pdf": true, ".doc": true, ".docx": true, ".xls": true,
				".jpg": true, ".png": true, ".txt": true}[inner] {
			return mk("Heuristic:Double-Extension", "high", "双扩展名伪装: "+base)
		}
		lowerPath := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
		inTemp := strings.Contains(lowerPath, "/temp/") || strings.Contains(lowerPath, "/tmp/")
		if inTemp {
			if e := entropy(head); e > 7.6 {
				return mk("Heuristic:Packed-PE-in-Temp", "medium",
					fmt.Sprintf("临时目录中的高熵可执行文件 (entropy=%.2f)，疑似加壳", e))
			}
		}
	}
	// autorun.inf launching an executable
	if strings.ToLower(filepath.Base(path)) == "autorun.inf" &&
		strings.Contains(low, "[autorun]") &&
		(strings.Contains(low, "open=") || strings.Contains(low, "shellexecute=")) {
		return mk("Heuristic:Autorun-Inf", "medium", "autorun.inf 自动运行可执行文件（U 盘蠕虫特征）")
	}
	return nil
}

func scanPaths(roots []string) (scanned int, threats []Threat) {
	threats = []Threat{}
	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			scanned++
			if t := scanFile(root); t != nil {
				threats = append(threats, *t)
			}
			continue
		}
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				low := strings.ToLower(strings.ReplaceAll(p, "\\", "/"))
				if strings.Contains(low, "/winsxs") ||
					strings.Contains(low, "/system volume information") ||
					strings.Contains(low, "/$recycle.bin") {
					return filepath.SkipDir
				}
				return nil
			}
			scanned++
			if t := scanFile(p); t != nil {
				threats = append(threats, *t)
			}
			return nil
		})
	}
	return
}

func quickScanPaths() []string {
	home, _ := os.UserHomeDir()
	paths := []string{
		filepath.Join(home, "Downloads"), filepath.Join(home, "Desktop"),
		filepath.Join(home, "Documents"),
	}
	if runtime.GOOS == "windows" {
		paths = append(paths, os.Getenv("TEMP"),
			filepath.Join(os.Getenv("APPDATA"),
				"Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
	} else {
		paths = append(paths, "/tmp")
	}
	var out []string
	for _, p := range paths {
		if p != "" {
			if _, err := os.Stat(p); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

func fullScanPaths() []string {
	if runtime.GOOS == "windows" {
		var out []string
		for _, d := range "CDEFGH" {
			root := string(d) + ":\\"
			if _, err := os.Stat(root); err == nil {
				out = append(out, root)
			}
		}
		return out
	}
	home, _ := os.UserHomeDir()
	return []string{home}
}

// ------------------------------------------------------------------ junk

func junkLocations() [][2]string {
	home, _ := os.UserHomeDir()
	var locs [][2]string
	if runtime.GOOS == "windows" {
		local := os.Getenv("LOCALAPPDATA")
		roaming := os.Getenv("APPDATA")
		windir := os.Getenv("WINDIR")
		if windir == "" {
			windir = `C:\Windows`
		}
		locs = [][2]string{
			{"系统临时文件", os.Getenv("TEMP")},
			{"Windows 临时文件", filepath.Join(windir, "Temp")},
			{"Chrome 缓存", filepath.Join(local, "Google", "Chrome", "User Data", "Default", "Cache")},
			{"Edge 缓存", filepath.Join(local, "Microsoft", "Edge", "User Data", "Default", "Cache")},
			{"Firefox 缓存", filepath.Join(roaming, "Mozilla", "Firefox", "Profiles")},
			{"微信缓存", filepath.Join(home, "Documents", "WeChat Files")},
			{"缩略图缓存", filepath.Join(local, "Microsoft", "Windows", "Explorer")},
			{"崩溃转储", filepath.Join(local, "CrashDumps")},
		}
	} else {
		locs = [][2]string{{"用户缓存", filepath.Join(home, ".cache")}, {"临时文件", "/tmp"}}
	}
	var out [][2]string
	for _, l := range locs {
		if l[1] != "" {
			if _, err := os.Stat(l[1]); err == nil {
				out = append(out, l)
			}
		}
	}
	return out
}

func scanJunk(minAge time.Duration) []JunkItem {
	items := []JunkItem{}
	cutoff := time.Now().Add(-minAge)
	for _, loc := range junkLocations() {
		category, root := loc[0], loc[1]
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || isProtectedPath(p) {
				return nil
			}
			low := strings.ToLower(p)
			if category == "微信缓存" || category == "Firefox 缓存" {
				ok := false
				for _, m := range []string{"cache", "temp", "tmp", "log", "crash", "thumb"} {
					if strings.Contains(low, m) {
						ok = true
					}
				}
				if !ok {
					return nil
				}
			}
			if category == "缩略图缓存" {
				name := strings.ToLower(filepath.Base(p))
				if !strings.HasPrefix(name, "thumbcache") && !strings.HasPrefix(name, "iconcache") {
					return nil
				}
			}
			info, err := d.Info()
			if err != nil || info.ModTime().After(cutoff) {
				return nil
			}
			items = append(items, JunkItem{p, info.Size(), category})
			return nil
		})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Size > items[j].Size })
	return items
}

func cleanJunk(items []JunkItem) (deleted int, freed int64, skipped int) {
	for _, item := range items {
		if isProtectedPath(item.Path) {
			skipped++
			continue
		}
		if err := os.Remove(item.Path); err != nil {
			skipped++ // in use / no permission
		} else {
			deleted++
			freed += item.Size
		}
	}
	return
}

func findLargeFiles(minBytes int64) []JunkItem {
	home, _ := os.UserHomeDir()
	found := []JunkItem{}
	filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if isProtectedPath(p) && p != home {
				return filepath.SkipDir
			}
			return nil
		}
		if info, err := d.Info(); err == nil && info.Size() >= minBytes {
			found = append(found, JunkItem{p, info.Size(), "大文件"})
		}
		return nil
	})
	sort.Slice(found, func(i, j int) bool { return found[i].Size > found[j].Size })
	if len(found) > 200 {
		found = found[:200]
	}
	return found
}

// ------------------------------------------------------------------ health

type CheckItem struct {
	Name      string `json:"name"`
	Status    string `json:"status"`
	Detail    string `json:"detail"`
	Deduction int    `json:"-"`
}

func healthCheck() (int, []CheckItem) {
	var items []CheckItem
	home, _ := os.UserHomeDir()
	if total, free, ok := diskUsage(home); ok && total > 0 {
		pct := float64(free) / float64(total) * 100
		switch {
		case pct < 5:
			items = append(items, CheckItem{"磁盘空间", "bad",
				fmt.Sprintf("系统盘仅剩 %s (%.0f%%)", humanSize(float64(free)), pct), 25})
		case pct < 15:
			items = append(items, CheckItem{"磁盘空间", "warn",
				fmt.Sprintf("系统盘剩余 %s (%.0f%%)", humanSize(float64(free)), pct), 10})
		default:
			items = append(items, CheckItem{"磁盘空间", "ok",
				fmt.Sprintf("剩余 %s (%.0f%%)", humanSize(float64(free)), pct), 0})
		}
	}
	if total, used, ok := memoryUsage(); ok && total > 0 {
		pct := float64(used) / float64(total) * 100
		status, ded := "ok", 0
		if pct > 90 {
			status, ded = "bad", 15
		} else if pct > 75 {
			status, ded = "warn", 7
		}
		items = append(items, CheckItem{"内存占用", status,
			fmt.Sprintf("已用 %.0f%% (%s / %s)", pct,
				humanSize(float64(used)), humanSize(float64(total))), ded})
	}
	junk := scanJunk(0)
	var junkBytes int64
	for _, j := range junk {
		junkBytes += j.Size
	}
	mu.Lock()
	lastJunk = junk
	mu.Unlock()
	gb := float64(junkBytes) / 1024 / 1024 / 1024
	switch {
	case gb > 5:
		items = append(items, CheckItem{"垃圾文件", "bad", "可清理 " + humanSize(float64(junkBytes)), 15})
	case gb > 1:
		items = append(items, CheckItem{"垃圾文件", "warn", "可清理 " + humanSize(float64(junkBytes)), 8})
	default:
		items = append(items, CheckItem{"垃圾文件", "ok", "可清理 " + humanSize(float64(junkBytes)), 0})
	}
	startup := listStartupItems()
	switch {
	case len(startup) > 20:
		items = append(items, CheckItem{"开机启动项", "warn", fmt.Sprintf("%d 项，建议精简", len(startup)), 10})
	case len(startup) > 10:
		items = append(items, CheckItem{"开机启动项", "warn", fmt.Sprintf("%d 项", len(startup)), 5})
	default:
		items = append(items, CheckItem{"开机启动项", "ok", fmt.Sprintf("%d 项", len(startup)), 0})
	}
	if suspicious := checkHosts(); len(suspicious) > 0 {
		items = append(items, CheckItem{"Hosts 文件", "warn",
			fmt.Sprintf("%d 条可疑重定向", len(suspicious)), 10})
	} else {
		items = append(items, CheckItem{"Hosts 文件", "ok", "无可疑重定向", 0})
	}
	score := 100
	for _, i := range items {
		score -= i.Deduction
	}
	if score < 0 {
		score = 0
	}
	return score, items
}

// ------------------------------------------------------------------ quarantine ops

func quarantineFile(path, threatName string) error {
	if isProtectedPath(path) {
		return fmt.Errorf("拒绝隔离系统受保护文件: %s", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	digest, err := sha256Of(path)
	if err != nil {
		return err
	}
	vaultPath := filepath.Join(appDataDir(), "vault",
		digest[:16]+"_"+randomHex(4)+".vault")
	if err := xorCopy(path, vaultPath); err != nil {
		return err
	}
	if vinfo, err := os.Stat(vaultPath); err != nil || vinfo.Size() != info.Size() {
		os.Remove(vaultPath)
		return fmt.Errorf("隔离副本写入不完整，已中止，原文件未动")
	}
	mu.Lock()
	store.Quarantine = append(store.Quarantine, QuarantineRecord{
		ID: randomHex(8), OriginalPath: path, VaultPath: vaultPath,
		SHA256: digest, ThreatName: threatName, Size: info.Size(),
		QuarantinedAt: time.Now().Format("2006-01-02 15:04"),
	})
	saveStore()
	mu.Unlock()
	return os.Remove(path)
}

func restoreQuarantine(id string) error {
	mu.Lock()
	defer mu.Unlock()
	for i, rec := range store.Quarantine {
		if rec.ID != id {
			continue
		}
		if _, err := os.Stat(rec.OriginalPath); err == nil {
			return fmt.Errorf("目标位置已有文件: %s", rec.OriginalPath)
		}
		os.MkdirAll(filepath.Dir(rec.OriginalPath), 0o755)
		if err := xorCopy(rec.VaultPath, rec.OriginalPath); err != nil {
			return err
		}
		if digest, err := sha256Of(rec.OriginalPath); err != nil || digest != rec.SHA256 {
			return fmt.Errorf("恢复后校验失败，文件可能损坏")
		}
		os.Remove(rec.VaultPath)
		store.Quarantine = append(store.Quarantine[:i], store.Quarantine[i+1:]...)
		saveStore()
		return nil
	}
	return fmt.Errorf("隔离记录不存在")
}

func deleteQuarantine(id string) error {
	mu.Lock()
	defer mu.Unlock()
	for i, rec := range store.Quarantine {
		if rec.ID == id {
			os.Remove(rec.VaultPath)
			store.Quarantine = append(store.Quarantine[:i], store.Quarantine[i+1:]...)
			saveStore()
			return nil
		}
	}
	return fmt.Errorf("隔离记录不存在")
}

// ------------------------------------------------------------------ toolbox

func hostsPath() string {
	if runtime.GOOS == "windows" {
		windir := os.Getenv("WINDIR")
		if windir == "" {
			windir = `C:\Windows`
		}
		return filepath.Join(windir, "System32", "drivers", "etc", "hosts")
	}
	return "/etc/hosts"
}

var watchedDomains = []string{"microsoft.com", "windowsupdate.com", "google.com",
	"baidu.com", "qq.com", "taobao.com", "alipay.com", "bank", "paypal.com"}

func checkHosts() []string {
	data, err := os.ReadFile(hostsPath())
	if err != nil {
		return nil
	}
	var suspicious []string
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.Fields(strings.TrimSpace(line))
		if len(parts) < 2 || strings.HasPrefix(parts[0], "#") {
			continue
		}
		if parts[0] == "127.0.0.1" || parts[0] == "::1" || parts[0] == "0.0.0.0" {
			continue
		}
		for _, domain := range parts[1:] {
			for _, w := range watchedDomains {
				if strings.Contains(strings.ToLower(domain), w) {
					suspicious = append(suspicious, strings.TrimSpace(line))
				}
			}
		}
	}
	return suspicious
}

func restoreHosts() (string, error) {
	if runtime.GOOS != "windows" {
		return "", fmt.Errorf("仅 Windows 支持一键恢复 hosts")
	}
	backup := filepath.Join(appDataDir(),
		"hosts_backup_"+time.Now().Format("20060102_150405")+".txt")
	data, err := os.ReadFile(hostsPath())
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(backup, data, 0o644); err != nil {
		return "", err
	}
	def := "# Restored by ShieldGuard-PC\n127.0.0.1 localhost\n::1 localhost\n"
	if err := os.WriteFile(hostsPath(), []byte(def), 0o644); err != nil {
		return "", fmt.Errorf("写入失败（需要管理员权限）: %v", err)
	}
	return "hosts 已恢复默认，原文件备份在 " + backup, nil
}

func shredFile(path string) (string, error) {
	if isProtectedPath(path) {
		return "", fmt.Errorf("拒绝粉碎系统受保护文件: %s", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return "", err
	}
	patterns := [][]byte{{0x00}, {0xff}, nil}
	for pass := 0; pass < 3; pass++ {
		f.Seek(0, io.SeekStart)
		remaining := info.Size()
		for remaining > 0 {
			n := int64(256 * 1024)
			if remaining < n {
				n = remaining
			}
			buf := make([]byte, n)
			if patterns[pass] == nil {
				rand.Read(buf)
			} else {
				for i := range buf {
					buf[i] = patterns[pass][0]
				}
			}
			if _, err := f.Write(buf); err != nil {
				f.Close()
				return "", err
			}
			remaining -= n
		}
		f.Sync()
	}
	f.Close()
	tmp := filepath.Join(filepath.Dir(path), randomHex(8)+".tmp")
	if err := os.Rename(path, tmp); err != nil {
		tmp = path
	}
	if err := os.Remove(tmp); err != nil {
		return "", err
	}
	return fmt.Sprintf("已粉碎 %s（3 次覆写，不可恢复）", filepath.Base(path)), nil
}

// ------------------------------------------------------------------ realtime guard

func guardLoop(stop chan struct{}) {
	home, _ := os.UserHomeDir()
	dirs := []string{filepath.Join(home, "Downloads"), filepath.Join(home, "Desktop")}
	if runtime.GOOS == "windows" {
		dirs = append(dirs, os.Getenv("TEMP"))
	} else {
		dirs = append(dirs, "/tmp")
	}
	known := map[string]bool{}
	for _, d := range dirs {
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			known[filepath.Join(d, e.Name())] = true
		}
	}
	knownDrives := removableDrives()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		for _, d := range dirs {
			entries, err := os.ReadDir(d)
			if err != nil {
				continue
			}
			for _, e := range entries {
				p := filepath.Join(d, e.Name())
				if known[p] || e.IsDir() {
					continue
				}
				known[p] = true
				if suspiciousExts[strings.ToLower(filepath.Ext(p))] {
					go func(path string) {
						time.Sleep(800 * time.Millisecond) // let writer finish
						if t := scanFile(path); t != nil {
							addAlert(fmt.Sprintf("实时防护发现可疑文件 %s: %s", t.Name, t.Path))
						}
					}(p)
				}
			}
		}
		drives := removableDrives()
		for _, d := range drives {
			found := false
			for _, k := range knownDrives {
				if k == d {
					found = true
				}
			}
			if !found {
				addAlert("检测到 U 盘插入: " + d + "，建议用自定义目录扫描它")
			}
		}
		knownDrives = drives
	}
}

func popupAutoLoop(stop chan struct{}) {
	seen := map[uintptr]bool{}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		for _, w := range listPopupWindows() {
			if w.MatchedRule == "" || seen[w.HWND] {
				continue
			}
			seen[w.HWND] = true
			if closeWindow(w.HWND) {
				addAlert(fmt.Sprintf("已拦截弹窗「%s」（来源: %s）", w.Title, w.ProcessName))
			}
		}
	}
}

// ------------------------------------------------------------------ network / apps (command based)

type ConnInfo struct {
	Process string `json:"process"`
	PID     string `json:"pid"`
	Proto   string `json:"proto"`
	Local   string `json:"local"`
	Remote  string `json:"remote"`
	Status  string `json:"status"`
}

func listConnections() []ConnInfo {
	out := []ConnInfo{}
	if runtime.GOOS != "windows" {
		return out
	}
	// PID -> process name via tasklist
	names := map[string]string{}
	if data, err := exec.Command("tasklist", "/fo", "csv", "/nh").Output(); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Split(strings.TrimSpace(line), `","`)
			if len(fields) >= 2 {
				names[strings.Trim(fields[1], `"`)] = strings.Trim(fields[0], `"`)
			}
		}
	}
	data, err := exec.Command("netstat", "-ano").Output()
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || (f[0] != "TCP" && f[0] != "UDP") {
			continue
		}
		c := ConnInfo{Proto: f[0], Local: f[1], Remote: f[2]}
		if f[0] == "TCP" && len(f) >= 5 {
			c.Status, c.PID = f[3], f[4]
		} else {
			c.Status, c.PID = "-", f[3]
		}
		c.Process = names[c.PID]
		if c.Process == "" {
			c.Process = "?"
		}
		out = append(out, c)
		if len(out) >= 300 {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Process < out[j].Process })
	return out
}

func firewallRule(program string, block bool) (string, error) {
	if runtime.GOOS != "windows" {
		return "", fmt.Errorf("仅 Windows 支持防火墙规则管理")
	}
	base := filepath.Base(program)
	name := "ShieldGuard-Block-" + base
	exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+name).Run()
	if !block {
		return "已恢复 " + base + " 联网", nil
	}
	out, err := exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
		"name="+name, "dir=out", "action=block", "program="+program,
		"enable=yes", "profile=any").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("netsh 失败（需要管理员权限）: %s", strings.TrimSpace(string(out)))
	}
	return "已禁止 " + base + " 联网（规则 " + name + "）", nil
}

var _ = strconv.Itoa

// ------------------------------------------------------------------ HTTP API

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) {
	json.NewDecoder(r.Body).Decode(v)
}

func apiError(w http.ResponseWriter, err error) {
	writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
}

func registerAPI(mux *http.ServeMux) {
	registerFeatureAPI(mux)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(uiHTML)
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "admin": isAdmin(),
			"os": runtime.GOOS, "guard": guardOn, "popupAuto": popupAutoOn,
			"alerts": alerts, "quarantineCount": len(store.Quarantine)})
	})
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		score, items := healthCheck()
		writeJSON(w, map[string]any{"ok": true, "score": score, "items": items})
	})
	mux.HandleFunc("/api/health/fix", func(w http.ResponseWriter, r *http.Request) {
		items := scanJunk(24 * time.Hour)
		deleted, freed, skipped := cleanJunk(items)
		writeJSON(w, map[string]any{"ok": true, "message": fmt.Sprintf(
			"已清理 %d 个文件，释放 %s，跳过 %d 个被占用文件",
			deleted, humanSize(float64(freed)), skipped)})
	})
	mux.HandleFunc("/api/scan", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Mode, Path string }
		readJSON(r, &req)
		var roots []string
		switch req.Mode {
		case "full":
			roots = fullScanPaths()
		case "custom":
			if req.Path == "" {
				apiError(w, fmt.Errorf("请选择要扫描的目录"))
				return
			}
			roots = []string{req.Path}
		default:
			roots = quickScanPaths()
		}
		start := time.Now()
		scanned, threats := scanPaths(roots)
		writeJSON(w, map[string]any{"ok": true, "scanned": scanned,
			"threats": threats, "seconds": time.Since(start).Seconds()})
	})
	mux.HandleFunc("/api/quarantine/add", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Path, Name string }
		readJSON(r, &req)
		if err := quarantineFile(req.Path, req.Name); err != nil {
			apiError(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "message": "已隔离 " + filepath.Base(req.Path)})
	})
	mux.HandleFunc("/api/trust/add", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Path string }
		readJSON(r, &req)
		digest, _ := sha256Of(req.Path)
		mu.Lock()
		store.Whitelist = append(store.Whitelist, TrustRecord{
			req.Path, digest, time.Now().Format("2006-01-02 15:04")})
		saveStore()
		mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "message": "已加入信任区"})
	})
	mux.HandleFunc("/api/quarantine/list", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "items": store.Quarantine,
			"whitelist": store.Whitelist})
	})
	mux.HandleFunc("/api/quarantine/restore", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ ID string }
		readJSON(r, &req)
		if err := restoreQuarantine(req.ID); err != nil {
			apiError(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "message": "已恢复到原位置"})
	})
	mux.HandleFunc("/api/quarantine/delete", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ ID string }
		readJSON(r, &req)
		if err := deleteQuarantine(req.ID); err != nil {
			apiError(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "message": "已彻底删除"})
	})
	mux.HandleFunc("/api/trust/remove", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Path string }
		readJSON(r, &req)
		mu.Lock()
		out := store.Whitelist[:0]
		for _, t := range store.Whitelist {
			if t.Path != req.Path {
				out = append(out, t)
			}
		}
		store.Whitelist = out
		saveStore()
		mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "message": "已移出信任区"})
	})
	mux.HandleFunc("/api/junk/scan", func(w http.ResponseWriter, r *http.Request) {
		items := scanJunk(0)
		mu.Lock()
		lastJunk = items
		mu.Unlock()
		var total int64
		for _, i := range items {
			total += i.Size
		}
		shown := items
		if len(shown) > 500 {
			shown = shown[:500]
		}
		writeJSON(w, map[string]any{"ok": true, "count": len(items),
			"total": total, "totalHuman": humanSize(float64(total)), "items": shown})
	})
	mux.HandleFunc("/api/junk/clean", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		items := lastJunk
		lastJunk = nil
		mu.Unlock()
		if len(items) == 0 {
			apiError(w, fmt.Errorf("请先扫描垃圾"))
			return
		}
		deleted, freed, skipped := cleanJunk(items)
		writeJSON(w, map[string]any{"ok": true, "message": fmt.Sprintf(
			"已删除 %d 个文件，释放 %s，跳过 %d 个被占用文件",
			deleted, humanSize(float64(freed)), skipped)})
	})
	mux.HandleFunc("/api/large", func(w http.ResponseWriter, r *http.Request) {
		items := findLargeFiles(500 * 1024 * 1024)
		writeJSON(w, map[string]any{"ok": true, "items": items})
	})
	mux.HandleFunc("/api/startup/list", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "items": listStartupItems(),
			"memory": memoryInfoText()})
	})
	mux.HandleFunc("/api/startup/toggle", func(w http.ResponseWriter, r *http.Request) {
		var req StartupItem
		readJSON(r, &req)
		msg, err := setStartupEnabled(req, !req.Enabled)
		if err != nil {
			apiError(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "message": msg})
	})
	mux.HandleFunc("/api/memory/trim", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "message": trimMemory()})
	})
	mux.HandleFunc("/api/popups/list", func(w http.ResponseWriter, r *http.Request) {
		var matched []PopupWindow
		for _, win := range listPopupWindows() {
			if win.MatchedRule != "" {
				matched = append(matched, win)
			}
		}
		if matched == nil {
			matched = []PopupWindow{}
		}
		writeJSON(w, map[string]any{"ok": true, "items": matched})
	})
	mux.HandleFunc("/api/popups/close", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ HWND uintptr }
		readJSON(r, &req)
		if closeWindow(req.HWND) {
			writeJSON(w, map[string]any{"ok": true, "message": "已发送关闭指令"})
		} else {
			apiError(w, fmt.Errorf("关闭失败（窗口可能已消失）"))
		}
	})
	mux.HandleFunc("/api/popups/auto", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ On bool }
		readJSON(r, &req)
		mu.Lock()
		if req.On && !popupAutoOn {
			popupStop = make(chan struct{})
			go popupAutoLoop(popupStop)
		}
		if !req.On && popupAutoOn {
			close(popupStop)
		}
		popupAutoOn = req.On
		mu.Unlock()
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/network/list", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "items": listConnections()})
	})
	mux.HandleFunc("/api/firewall", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Path  string
			Block bool
		}
		readJSON(r, &req)
		msg, err := firewallRule(req.Path, req.Block)
		if err != nil {
			apiError(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "message": msg})
	})
	mux.HandleFunc("/api/apps/list", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "items": listInstalledApps()})
	})
	mux.HandleFunc("/api/apps/uninstall", func(w http.ResponseWriter, r *http.Request) {
		var req InstalledApp
		readJSON(r, &req)
		msg, err := uninstallApp(req)
		if err != nil {
			apiError(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "message": msg})
	})
	mux.HandleFunc("/api/apps/leftovers", func(w http.ResponseWriter, r *http.Request) {
		var req InstalledApp
		readJSON(r, &req)
		writeJSON(w, map[string]any{"ok": true, "items": findLeftovers(req)})
	})
	mux.HandleFunc("/api/toolbox/hosts", func(w http.ResponseWriter, r *http.Request) {
		suspicious := checkHosts()
		msg := "Hosts 正常，未发现可疑重定向"
		if len(suspicious) > 0 {
			msg = "发现可疑 Hosts 重定向:\n" + strings.Join(suspicious, "\n")
		}
		writeJSON(w, map[string]any{"ok": true, "message": msg})
	})
	mux.HandleFunc("/api/toolbox/hosts/restore", func(w http.ResponseWriter, r *http.Request) {
		msg, err := restoreHosts()
		if err != nil {
			apiError(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "message": msg})
	})
	mux.HandleFunc("/api/toolbox/shred", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Path string }
		readJSON(r, &req)
		msg, err := shredFile(req.Path)
		if err != nil {
			apiError(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "message": msg})
	})
	mux.HandleFunc("/api/toolbox/homepage", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ URL string }
		readJSON(r, &req)
		msg, err := setHomepage(req.URL)
		if err != nil {
			apiError(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "message": msg})
	})
	mux.HandleFunc("/api/pick", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Kind string }
		readJSON(r, &req)
		path, err := pickPath(req.Kind)
		if err != nil {
			apiError(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "path": path})
	})
	mux.HandleFunc("/api/guard", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ On bool }
		readJSON(r, &req)
		mu.Lock()
		if req.On && !guardOn {
			guardStop = make(chan struct{})
			go guardLoop(guardStop)
		}
		if !req.On && guardOn {
			close(guardStop)
		}
		guardOn = req.On
		mu.Unlock()
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/exit", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "message": "ShieldGuard-PC 已退出"})
		go func() {
			time.Sleep(300 * time.Millisecond)
			os.Exit(0)
		}()
	})
}

func memoryInfoText() string {
	total, used, ok := memoryUsage()
	if !ok || total == 0 {
		return "内存信息不可用"
	}
	return fmt.Sprintf("内存已用 %.0f%% (%s / %s)",
		float64(used)/float64(total)*100,
		humanSize(float64(used)), humanSize(float64(total)))
}

// ------------------------------------------------------------------ main

func main() {
	noOpen := flag.Bool("no-open", false, "do not open the UI window")
	noElevate := flag.Bool("no-elevate", false, "do not request administrator rights")
	port := flag.Int("port", 0, "local UI port (0 = random)")
	flag.Parse()

	// Kingsoft-style: ask for administrator rights up front (firewall,
	// HKLM startup items and hosts restore need it). Declining still
	// runs the app with reduced features.
	if runtime.GOOS == "windows" && !*noElevate && !isAdmin() {
		if elevateSelf() {
			return // elevated copy takes over
		}
	}

	loadStore()
	mux := http.NewServeMux()
	registerAPI(mux)
	if *port == 0 {
		*port = 18765 // fixed local port enables single-instance reopen
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		// Already running (e.g. window closed but guard still active):
		// just reopen the UI of the existing instance.
		existing := fmt.Sprintf("http://127.0.0.1:%d/", *port)
		client := http.Client{Timeout: 2 * time.Second}
		if resp, herr := client.Get(existing + "api/status"); herr == nil && resp.StatusCode == 200 {
			resp.Body.Close()
			if !*noOpen {
				openAppWindow(existing)
			}
			return
		}
		fmt.Println("启动失败:", err)
		os.Exit(1)
	}
	url := "http://" + ln.Addr().String() + "/"
	fmt.Println("ShieldGuard-PC 安全管家已启动:", url)
	fmt.Println("关闭界面窗口不会退出程序，在界面右上角点「退出」彻底关闭。")
	if !*noOpen {
		go func() {
			time.Sleep(300 * time.Millisecond)
			openAppWindow(url)
		}()
	}
	// Realtime guard on by default, like a real antivirus.
	mu.Lock()
	guardOn = true
	guardStop = make(chan struct{})
	go guardLoop(guardStop)
	mu.Unlock()
	http.Serve(ln, mux)
}
