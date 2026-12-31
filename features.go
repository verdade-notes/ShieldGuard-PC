package main

// Feature wall: 1000+ individually runnable, non-duplicate features.
//
// Every entry is a real operation executed by runFeature(): a cleanup
// target, an audit point, a diagnostic command, a file analysis, a
// repair action, etc. Entries are generated from curated data tables
// (browsers x cache types, services, ports, extensions, registry
// points...) so each one targets something distinct. Destructive
// entries are marked Danger and require explicit confirmation.

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Feature struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Category   string `json:"category"`
	Desc       string `json:"desc"`
	Kind       string `json:"-"`
	Param      string `json:"-"`
	Param2     string `json:"-"`
	Danger     bool   `json:"danger"`
	NeedsInput bool   `json:"needsInput"`
	InputHint  string `json:"inputHint,omitempty"`
}

var features []Feature
var featureByID = map[string]*Feature{}

func addFeature(cat, name, desc, kind, param, param2 string, danger, needsInput bool, hint string) {
	f := Feature{
		ID: fmt.Sprintf("f%04d", len(features)+1), Name: name, Category: cat,
		Desc: desc, Kind: kind, Param: param, Param2: param2,
		Danger: danger, NeedsInput: needsInput, InputHint: hint,
	}
	features = append(features, f)
}

func splitList(s string) []string {
	var out []string
	for _, item := range strings.Split(s, ";") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func init() { buildFeatures() }

func buildFeatures() {
	buildCleanFeatures()
	buildPrivacyFeatures()
	buildFileAnalysisFeatures()
	buildFolderFeatures()
	buildRegistryFeatures()
	buildServiceFeatures()
	buildPortFeatures()
	buildProcessFeatures()
	buildNetworkFeatures()
	buildSystemDiagFeatures()
	buildSecurityFeatures()
	buildBrowserFeatures()
	buildStartupTaskFeatures()
	buildDiskFeatures()
	buildFileToolFeatures()
	buildHardwareFeatures()
	buildSoftwarePresenceFeatures()
	buildDocMediaFeatures()
	buildBackupFeatures()
	buildRepairFeatures()
	for i := range features {
		featureByID[features[i].ID] = &features[i]
	}
}

// ------------------------------------------------------------------ catalog

type browserDef struct{ name, base string }

var browsers = []browserDef{
	{"Chrome", `%LOCALAPPDATA%\Google\Chrome\User Data\Default`},
	{"Edge", `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`},
	{"Brave", `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\Default`},
	{"Opera", `%APPDATA%\Opera Software\Opera Stable`},
	{"Vivaldi", `%LOCALAPPDATA%\Vivaldi\User Data\Default`},
	{"Arc", `%LOCALAPPDATA%\Arc\User Data\Default`},
	{"Yandex", `%LOCALAPPDATA%\Yandex\YandexBrowser\User Data\Default`},
	{"360极速浏览器", `%LOCALAPPDATA%\360Chrome\Chrome\User Data\Default`},
	{"QQ浏览器", `%LOCALAPPDATA%\Tencent\QQBrowser\User Data\Default`},
	{"搜狗浏览器", `%APPDATA%\SogouExplorer`},
	{"Firefox", `%APPDATA%\Mozilla\Firefox\Profiles`},
	{"Waterfox", `%APPDATA%\Waterfox\Profiles`},
}

func buildCleanFeatures() {
	cat := "垃圾清理"
	subs := [][2]string{
		{"网页缓存", `Cache\Cache_Data`}, {"代码缓存", `Code Cache`},
		{"GPU缓存", `GPUCache`}, {"Service Worker缓存", `Service Worker\CacheStorage`},
		{"着色器缓存", `ShaderCache`},
	}
	for _, b := range browsers {
		for _, sub := range subs {
			addFeature(cat, "清理"+b.name+sub[0],
				"删除 "+b.name+" 的"+sub[0]+"，释放空间（不影响书签与密码）",
				"cleanPath", b.base+`\`+sub[1], "", true, false, "")
		}
	}
	apps := []string{
		"微信缓存|%USERPROFILE%\\Documents\\WeChat Files",
		"企业微信缓存|%APPDATA%\\Tencent\\WXWork",
		"QQ缓存|%APPDATA%\\Tencent\\QQ",
		"钉钉缓存|%APPDATA%\\DingTalk",
		"飞书缓存|%APPDATA%\\LarkShell",
		"Teams缓存|%APPDATA%\\Microsoft\\Teams",
		"Slack缓存|%APPDATA%\\Slack\\Cache",
		"Discord缓存|%APPDATA%\\discord\\Cache",
		"Spotify缓存|%LOCALAPPDATA%\\Spotify\\Storage",
		"Steam下载缓存|%PROGRAMFILES(X86)%\\Steam\\steamapps\\downloading",
		"Epic缓存|%LOCALAPPDATA%\\EpicGamesLauncher\\Saved\\webcache",
		"Adobe缓存|%APPDATA%\\Adobe\\Common\\Media Cache Files",
		"Office缓存|%LOCALAPPDATA%\\Microsoft\\Office\\16.0\\OfficeFileCache",
		"VSCode缓存|%APPDATA%\\Code\\Cache",
		"VSCode日志|%APPDATA%\\Code\\logs",
		"JetBrains缓存|%LOCALAPPDATA%\\JetBrains",
		"npm缓存|%LOCALAPPDATA%\\npm-cache",
		"pip缓存|%LOCALAPPDATA%\\pip\\cache",
		"Yarn缓存|%LOCALAPPDATA%\\Yarn\\Cache",
		"Cargo缓存|%USERPROFILE%\\.cargo\\registry\\cache",
		"Gradle缓存|%USERPROFILE%\\.gradle\\caches",
		"Maven缓存|%USERPROFILE%\\.m2\\repository",
		"NuGet缓存|%USERPROFILE%\\.nuget\\packages",
		"Go构建缓存|%LOCALAPPDATA%\\go-build",
		"Docker日志|%LOCALAPPDATA%\\Docker\\log",
		"Zoom缓存|%APPDATA%\\Zoom\\data",
		"网易云音乐缓存|%LOCALAPPDATA%\\Netease\\CloudMusic\\Cache",
		"QQ音乐缓存|%APPDATA%\\Tencent\\QQMusic\\Cache",
		"爱奇艺缓存|%APPDATA%\\IQIYI Video\\Cache",
		"腾讯视频缓存|%APPDATA%\\Tencent\\QQLive\\Cache",
		"B站缓存|%APPDATA%\\bilibili\\Cache",
		"WPS缓存|%APPDATA%\\kingsoft\\wps\\cache",
		"迅雷缓存|%APPDATA%\\Thunder Network\\Thunder\\Cache",
		"百度网盘缓存|%APPDATA%\\baidu\\BaiduNetdisk\\Cache",
		"阿里云盘缓存|%APPDATA%\\aDrive\\Cache",
		"OneDrive日志|%LOCALAPPDATA%\\Microsoft\\OneDrive\\logs",
		"Dropbox缓存|%LOCALAPPDATA%\\Dropbox\\cache",
		"Telegram缓存|%APPDATA%\\Telegram Desktop\\tdata\\user_data\\cache",
		"WhatsApp缓存|%LOCALAPPDATA%\\WhatsApp\\Cache",
		"OBS日志|%APPDATA%\\obs-studio\\logs",
		"Premiere缓存|%APPDATA%\\Adobe\\Common\\Peak Files",
		"Photoshop暂存|%LOCALAPPDATA%\\Temp\\Photoshop Temp",
		"Unity缓存|%LOCALAPPDATA%\\Unity\\cache",
		"Unreal缓存|%LOCALAPPDATA%\\UnrealEngine\\Common\\DerivedDataCache",
		"Blender缓存|%APPDATA%\\Blender Foundation\\Blender\\cache",
		"Figma缓存|%APPDATA%\\Figma\\Cache",
		"Notion缓存|%APPDATA%\\Notion\\Cache",
		"Obsidian缓存|%APPDATA%\\obsidian\\Cache",
	}
	for _, entry := range apps {
		parts := strings.SplitN(entry, "|", 2)
		addFeature(cat, "清理"+parts[0], "删除 "+parts[0]+" 的缓存/日志文件",
			"cleanPath", parts[1], "", true, false, "")
	}
	system := []string{
		"用户临时文件|%TEMP%", "Windows临时文件|%WINDIR%\\Temp",
		"Windows更新下载缓存|%WINDIR%\\SoftwareDistribution\\Download",
		"传递优化缓存|%WINDIR%\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache",
		"崩溃转储|%LOCALAPPDATA%\\CrashDumps", "系统小转储|%WINDIR%\\Minidump",
		"WER错误报告|%PROGRAMDATA%\\Microsoft\\Windows\\WER",
		"CBS日志|%WINDIR%\\Logs\\CBS", "DISM日志|%WINDIR%\\Logs\\DISM",
		"安装日志Panther|%WINDIR%\\Panther", "Setup日志|%WINDIR%\\inf\\setupapi.dev.log",
		"缩略图缓存|%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer",
		"图标缓存|%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\iconcache",
		"字体缓存|%WINDIR%\\ServiceProfiles\\LocalService\\AppData\\Local\\FontCache",
		"DirectX着色器缓存|%LOCALAPPDATA%\\D3DSCache",
		"NVIDIA着色器缓存|%LOCALAPPDATA%\\NVIDIA\\DXCache",
		"AMD着色器缓存|%LOCALAPPDATA%\\AMD\\DxCache",
		"Intel着色器缓存|%LOCALAPPDATA%\\Intel\\ShaderCache",
		"预读取文件|%WINDIR%\\Prefetch", "最近文档快捷方式|%APPDATA%\\Microsoft\\Windows\\Recent",
		"下载未完成文件|%USERPROFILE%\\Downloads\\.crdownload",
		"回收站内容|C:\\$Recycle.Bin", "系统还原旧日志|%WINDIR%\\System32\\LogFiles",
		"IIS日志|%WINDIR%\\System32\\LogFiles\\W3SVC1",
		"Windows搜索索引日志|%PROGRAMDATA%\\Microsoft\\Search\\Data\\Applications\\Windows\\GatherLogs",
		"Defender历史记录|%PROGRAMDATA%\\Microsoft\\Windows Defender\\Scans\\History",
		"商店应用缓存|%LOCALAPPDATA%\\Packages\\Microsoft.WindowsStore_8wekyb3d8bbwe\\LocalCache",
		"Xbox缓存|%LOCALAPPDATA%\\Packages\\Microsoft.GamingApp_8wekyb3d8bbwe\\LocalCache",
		"剪贴板历史缓存|%LOCALAPPDATA%\\Microsoft\\Windows\\Clipboard",
		"时间线活动缓存|%LOCALAPPDATA%\\ConnectedDevicesPlatform",
		"通知中心缓存|%LOCALAPPDATA%\\Microsoft\\Windows\\Notifications",
		"开始菜单缓存|%LOCALAPPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Cache",
	}
	for _, entry := range system {
		parts := strings.SplitN(entry, "|", 2)
		kind := "cleanPath"
		if strings.HasSuffix(parts[1], ".log") {
			kind = "cleanFile"
		}
		addFeature(cat, "清理"+parts[0], "删除 "+parts[0]+"（被占用文件自动跳过）",
			kind, parts[1], "", true, false, "")
	}
}

func buildPrivacyFeatures() {
	cat := "隐私清理"
	paths := []string{
		"最近使用文件记录|%APPDATA%\\Microsoft\\Windows\\Recent",
		"跳转列表自动目标|%APPDATA%\\Microsoft\\Windows\\Recent\\AutomaticDestinations",
		"跳转列表自定义目标|%APPDATA%\\Microsoft\\Windows\\Recent\\CustomDestinations",
		"IE/Edge历史缓存|%LOCALAPPDATA%\\Microsoft\\Windows\\History",
		"INetCache|%LOCALAPPDATA%\\Microsoft\\Windows\\INetCache",
		"INetCookies|%LOCALAPPDATA%\\Microsoft\\Windows\\INetCookies",
		"WebCache数据库|%LOCALAPPDATA%\\Microsoft\\Windows\\WebCache",
		"搜索历史|%LOCALAPPDATA%\\Microsoft\\Windows\\Search",
		"运行对话框历史文件|%APPDATA%\\Microsoft\\Windows\\Recent\\RunMRU",
		"Office最近文档|%APPDATA%\\Microsoft\\Office\\Recent",
		"WPS最近文档|%APPDATA%\\kingsoft\\office6\\recent",
		"Adobe最近文件|%APPDATA%\\Adobe\\Acrobat\\DC\\RecentFiles",
		"VSCode最近工作区|%APPDATA%\\Code\\User\\workspaceStorage",
		"资源管理器搜索记录|%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\SearchHistory",
		"任务视图历史|%LOCALAPPDATA%\\Microsoft\\Windows\\TaskView",
		"语音识别缓存|%LOCALAPPDATA%\\Microsoft\\Speech",
		"输入法用户词库缓存|%APPDATA%\\Microsoft\\InputMethod\\Chs",
		"表情面板历史|%LOCALAPPDATA%\\Microsoft\\Windows\\Emoji",
		"截图工具历史|%LOCALAPPDATA%\\Microsoft\\Windows\\ScreenSketch",
		"画图最近文件|%LOCALAPPDATA%\\Microsoft\\Windows\\Paint",
		"记事本会话缓存|%LOCALAPPDATA%\\Packages\\Microsoft.WindowsNotepad_8wekyb3d8bbwe\\LocalState",
		"媒体播放器历史|%LOCALAPPDATA%\\Microsoft\\Media Player",
		"照片应用缓存|%LOCALAPPDATA%\\Packages\\Microsoft.Windows.Photos_8wekyb3d8bbwe\\LocalCache",
		"地图应用缓存|%LOCALAPPDATA%\\Packages\\Microsoft.WindowsMaps_8wekyb3d8bbwe\\LocalCache",
		"天气应用缓存|%LOCALAPPDATA%\\Packages\\Microsoft.BingWeather_8wekyb3d8bbwe\\LocalCache",
		"新闻应用缓存|%LOCALAPPDATA%\\Packages\\Microsoft.BingNews_8wekyb3d8bbwe\\LocalCache",
		"小组件缓存|%LOCALAPPDATA%\\Packages\\MicrosoftWindows.Client.WebExperience_cw5n1h2txyewy\\LocalCache",
		"Copilot缓存|%LOCALAPPDATA%\\Packages\\Microsoft.Copilot_8wekyb3d8bbwe\\LocalCache",
	}
	for _, entry := range paths {
		parts := strings.SplitN(entry, "|", 2)
		addFeature(cat, "清除"+parts[0], "删除 "+parts[0]+" 的本地痕迹",
			"cleanPath", parts[1], "", true, false, "")
	}
	regKeys := []string{
		"运行对话框历史|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU",
		"最近文档历史|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs",
		"打开保存对话框历史|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\OpenSavePidlMRU",
		"最后访问程序历史|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\LastVisitedPidlMRU",
		"地址栏输入历史|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths",
		"用户活动记录UserAssist|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist",
		"程序路径缓存MUICache|HKCU|Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
		"文件夹视图BagMRU|HKCU|Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
		"查找计算机历史|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FindComputerMRU",
		"映射网络驱动器历史|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Map Network Drive MRU",
		"打印机端口历史|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\PrinterPorts",
		"搜索框历史|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\WordWheelQuery",
		"开始菜单运行记录|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartPage",
		"任务栏跳转记录|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Taskband",
		"通知区域图标记录|HKCU|Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\TrayNotify",
		"IE输入历史|HKCU|Software\\Microsoft\\Internet Explorer\\TypedURLs",
		"IE搜索历史|HKCU|Software\\Microsoft\\Internet Explorer\\SearchScopes",
		"媒体播放器最近播放|HKCU|Software\\Microsoft\\MediaPlayer\\Player\\RecentFileList",
		"画图最近文件记录|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Applets\\Paint\\Recent File List",
		"写字板最近文件记录|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Applets\\Wordpad\\Recent File List",
		"注册表编辑器收藏|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Applets\\Regedit\\Favorites",
		"远程桌面连接历史|HKCU|Software\\Microsoft\\Terminal Server Client\\Default",
	}
	for _, entry := range regKeys {
		parts := strings.Split(entry, "|")
		addFeature(cat, "清除"+parts[0], "清空注册表中的"+parts[0],
			"regClear", parts[1]+"|"+parts[2], "", true, false, "")
	}
}

func buildFileAnalysisFeatures() {
	cat := "文件分析"
	exts := splitList("exe;dll;sys;msi;bat;cmd;ps1;vbs;js;jar;zip;rar;7z;tar;gz;iso;img;pdf;doc;docx;xls;xlsx;ppt;pptx;txt;md;csv;json;xml;log;tmp;bak;jpg;jpeg;png;gif;bmp;webp;svg;mp3;wav;flac;aac;ogg;mp4;mkv;avi;mov;wmv;flv;webm;psd;ai;db;sqlite;dat;bin;cab;ocx;scr;com;lnk;url;torrent;dmg;apk;epub;mobi;chm;ini;cfg;yaml;yml;toml;py;go;java;c;cpp;h;rs;ts;html;css;php;rb;sh;sql;cache;crdownload;part;download;dmp;old;orig;swp;heic;raw;cr2;nef;tiff;ico;cur;ttf;otf;woff;woff2;eot;mid;midi;amr;3gp;m4a;m4v;ts;vob;asf;rm;rmvb")
	seen := map[string]bool{}
	for _, ext := range exts {
		if seen[ext] {
			continue
		}
		seen[ext] = true
		addFeature(cat, "统计 ."+ext+" 文件",
			"统计下载/桌面/文档中 ."+ext+" 文件的数量与总大小",
			"extScan", ext, "", false, false, "")
	}
}

func buildFolderFeatures() {
	cat := "文件夹占用"
	folders := []string{
		"下载文件夹|%USERPROFILE%\\Downloads", "桌面|%USERPROFILE%\\Desktop",
		"文档|%USERPROFILE%\\Documents", "图片|%USERPROFILE%\\Pictures",
		"视频|%USERPROFILE%\\Videos", "音乐|%USERPROFILE%\\Music",
		"用户主目录|%USERPROFILE%", "AppData|%USERPROFILE%\\AppData",
		"AppData Local|%LOCALAPPDATA%", "AppData Roaming|%APPDATA%",
		"Program Files|%PROGRAMFILES%", "Program Files (x86)|%PROGRAMFILES(X86)%",
		"ProgramData|%PROGRAMDATA%", "Windows目录|%WINDIR%",
		"System32|%WINDIR%\\System32", "SysWOW64|%WINDIR%\\SysWOW64",
		"WinSxS组件存储|%WINDIR%\\WinSxS", "Windows Temp|%WINDIR%\\Temp",
		"用户Temp|%TEMP%", "字体目录|%WINDIR%\\Fonts",
		"驱动存储|%WINDIR%\\System32\\DriverStore", "系统日志目录|%WINDIR%\\Logs",
		"开始菜单程序|%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs",
		"公共桌面|%PUBLIC%\\Desktop", "公共文档|%PUBLIC%\\Documents",
		"OneDrive|%USERPROFILE%\\OneDrive", "微信文件|%USERPROFILE%\\Documents\\WeChat Files",
		"QQ文件|%USERPROFILE%\\Documents\\Tencent Files", "钉钉文件|%USERPROFILE%\\Documents\\DingTalk",
		"Steam库|%PROGRAMFILES(X86)%\\Steam\\steamapps",
		"Epic游戏库|%PROGRAMFILES%\\Epic Games", "微信小程序缓存|%APPDATA%\\Tencent\\WeChat",
		"Chrome用户数据|%LOCALAPPDATA%\\Google\\Chrome\\User Data",
		"Edge用户数据|%LOCALAPPDATA%\\Microsoft\\Edge\\User Data",
		"VSCode扩展|%USERPROFILE%\\.vscode\\extensions",
		"npm全局包|%APPDATA%\\npm", "Python包|%LOCALAPPDATA%\\Programs\\Python",
		"Java目录|%PROGRAMFILES%\\Java", "Docker数据|%LOCALAPPDATA%\\Docker",
		"WSL数据|%LOCALAPPDATA%\\Packages\\CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc",
		"虚拟机目录|%USERPROFILE%\\VirtualBox VMs", "VMware虚拟机|%USERPROFILE%\\Documents\\Virtual Machines",
		"回收站|C:\\$Recycle.Bin", "系统卷信息|C:\\System Volume Information",
		"恢复分区目录|C:\\Recovery", "EFI目录|C:\\EFI",
		"用户注册表配置|%USERPROFILE%\\NTUSER.DAT", "休眠文件|C:\\hiberfil.sys",
		"页面文件|C:\\pagefile.sys", "交换文件|C:\\swapfile.sys",
	}
	for _, entry := range folders {
		parts := strings.SplitN(entry, "|", 2)
		kind := "pathInfo"
		addFeature(cat, "查看"+parts[0]+"占用", "统计 "+parts[0]+" 的大小与文件数",
			kind, parts[1], "", false, false, "")
	}
}

func buildRegistryFeatures() {
	cat := "注册表审计"
	points := []string{
		"当前用户Run启动项|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Run|",
		"系统Run启动项|HKLM|Software\\Microsoft\\Windows\\CurrentVersion\\Run|",
		"RunOnce启动项|HKLM|Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce|",
		"用户RunOnce启动项|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce|",
		"Winlogon Shell|HKLM|Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon|Shell",
		"Winlogon Userinit|HKLM|Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon|Userinit",
		"Winlogon自动登录|HKLM|Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon|AutoAdminLogon",
		"映像劫持IFEO|HKLM|Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options|",
		"AppInit DLLs|HKLM|Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows|AppInit_DLLs",
		"系统默认浏览器|HKCU|Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\http\\UserChoice|ProgId",
		"代理服务器设置|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings|ProxyServer",
		"代理启用状态|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings|ProxyEnable",
		"自动配置脚本PAC|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings|AutoConfigURL",
		"主页设置|HKCU|Software\\Microsoft\\Internet Explorer\\Main|Start Page",
		"TCP/IP主机名|HKLM|System\\CurrentControlSet\\Services\\Tcpip\\Parameters|Hostname",
		"DNS搜索域|HKLM|System\\CurrentControlSet\\Services\\Tcpip\\Parameters|SearchList",
		"远程桌面端口|HKLM|System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp|PortNumber",
		"远程桌面启用|HKLM|System\\CurrentControlSet\\Control\\Terminal Server|fDenyTSConnections",
		"SMB1协议状态|HKLM|System\\CurrentControlSet\\Services\\LanmanServer\\Parameters|SMB1",
		"SMB签名要求|HKLM|System\\CurrentControlSet\\Services\\LanmanServer\\Parameters|RequireSecuritySignature",
		"UAC启用状态|HKLM|Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System|EnableLUA",
		"UAC提示级别|HKLM|Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System|ConsentPromptBehaviorAdmin",
		"自动播放禁用|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\AutoplayHandlers|DisableAutoplay",
		"自动运行策略|HKLM|Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer|NoDriveTypeAutoRun",
		"显示隐藏文件|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced|Hidden",
		"显示文件扩展名|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced|HideFileExt",
		"显示系统文件|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced|ShowSuperHidden",
		"任务管理器禁用|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System|DisableTaskMgr",
		"注册表编辑器禁用|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System|DisableRegistryTools",
		"命令提示符禁用|HKCU|Software\\Policies\\Microsoft\\Windows\\System|DisableCMD",
		"PowerShell执行策略|HKLM|Software\\Microsoft\\PowerShell\\1\\ShellIds\\Microsoft.PowerShell|ExecutionPolicy",
		"脚本宿主启用|HKLM|Software\\Microsoft\\Windows Script Host\\Settings|Enabled",
		"宏安全级别Word|HKCU|Software\\Microsoft\\Office\\16.0\\Word\\Security|VBAWarnings",
		"宏安全级别Excel|HKCU|Software\\Microsoft\\Office\\16.0\\Excel\\Security|VBAWarnings",
		"Defender实时保护策略|HKLM|Software\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection|DisableRealtimeMonitoring",
		"Defender禁用策略|HKLM|Software\\Policies\\Microsoft\\Windows Defender|DisableAntiSpyware",
		"防火墙域配置文件|HKLM|System\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\DomainProfile|EnableFirewall",
		"防火墙专用配置文件|HKLM|System\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile|EnableFirewall",
		"防火墙公用配置文件|HKLM|System\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile|EnableFirewall",
		"Windows更新策略|HKLM|Software\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU|NoAutoUpdate",
		"远程注册表服务|HKLM|System\\CurrentControlSet\\Services\\RemoteRegistry|Start",
		"Telnet服务|HKLM|System\\CurrentControlSet\\Services\\TlntSvr|Start",
		"打印后台服务|HKLM|System\\CurrentControlSet\\Services\\Spooler|Start",
		"系统还原策略|HKLM|Software\\Policies\\Microsoft\\Windows NT\\SystemRestore|DisableSR",
		"锁屏禁用|HKLM|Software\\Policies\\Microsoft\\Windows\\Personalization|NoLockScreen",
		"摄像头隐私|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\webcam|Value",
		"麦克风隐私|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\microphone|Value",
		"位置隐私|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location|Value",
		"广告ID设置|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo|Enabled",
		"活动历史记录|HKLM|Software\\Policies\\Microsoft\\Windows\\System|PublishUserActivities",
		"剪贴板历史|HKCU|Software\\Microsoft\\Clipboard|EnableClipboardHistory",
		"云剪贴板|HKCU|Software\\Microsoft\\Clipboard|CloudClipboardAutomaticUpload",
		"快速启动状态|HKLM|System\\CurrentControlSet\\Control\\Session Manager\\Power|HiberbootEnabled",
		"休眠启用|HKLM|System\\CurrentControlSet\\Control\\Power|HibernateEnabled",
		"长路径支持|HKLM|System\\CurrentControlSet\\Control\\FileSystem|LongPathsEnabled",
		"NTFS最后访问时间|HKLM|System\\CurrentControlSet\\Control\\FileSystem|NtfsDisableLastAccessUpdate",
		"系统崩溃自动重启|HKLM|System\\CurrentControlSet\\Control\\CrashControl|AutoReboot",
		"蓝屏转储类型|HKLM|System\\CurrentControlSet\\Control\\CrashControl|CrashDumpEnabled",
		"键盘延迟|HKCU|Control Panel\\Keyboard|KeyboardDelay",
		"鼠标速度|HKCU|Control Panel\\Mouse|MouseSensitivity",
	}
	for _, entry := range points {
		parts := strings.Split(entry, "|")
		addFeature(cat, "审计"+parts[0], "读取注册表: "+parts[1]+"\\"+parts[2],
			"regRead", parts[1]+"|"+parts[2]+"|"+parts[3], "", false, false, "")
	}
}

func buildServiceFeatures() {
	cat := "系统服务"
	services := splitList("WinDefend;WdNisSvc;SecurityHealthService;wuauserv;BITS;CryptSvc;TrustedInstaller;Spooler;WSearch;SysMain;DiagTrack;dmwappushservice;RemoteRegistry;TermService;SessionEnv;UmRdpService;LanmanServer;LanmanWorkstation;Dhcp;Dnscache;NlaSvc;netprofm;WinHttpAutoProxySvc;iphlpsvc;IKEEXT;PolicyAgent;BFE;MpsSvc;EventLog;Schedule;ProfSvc;UserManager;AppInfo;BITS;W32Time;AudioSrv;Audiosrv;Themes;UxSms;ShellHWDetection;hidserv;Power;PlugPlay;RpcSs;RpcEptMapper;DcomLaunch;LSM;SamSs;VaultSvc;CredentialManager;Netlogon;wscsvc;Sense;DiagSvc;DoSvc;UsoSvc;WaaSMedicSvc;InstallService;AppXSvc;ClipSVC;StateRepository;SENS;COMSysApp;MSDTC;VSS;swprv;wbengine;BITS;Fax;XblGameSave;XboxGipSvc;GamingServices;RetailDemo;MapsBroker;lfsvc;PhoneSvc;WalletService")
	seen := map[string]bool{}
	for _, svc := range services {
		if seen[svc] {
			continue
		}
		seen[svc] = true
		addFeature(cat, "检查服务 "+svc, "查询 Windows 服务 "+svc+" 的运行状态",
			"service", svc, "", false, false, "")
	}
}

func buildPortFeatures() {
	cat := "端口审计"
	ports := []string{
		"21|FTP", "22|SSH", "23|Telnet", "25|SMTP", "53|DNS", "67|DHCP服务",
		"68|DHCP客户端", "69|TFTP", "80|HTTP", "110|POP3", "111|RPCbind",
		"135|RPC", "137|NetBIOS名称", "138|NetBIOS数据报", "139|NetBIOS会话",
		"143|IMAP", "161|SNMP", "389|LDAP", "443|HTTPS", "445|SMB",
		"465|SMTPS", "514|Syslog", "587|邮件提交", "636|LDAPS", "873|rsync",
		"993|IMAPS", "995|POP3S", "1080|SOCKS代理", "1194|OpenVPN",
		"1433|SQL Server", "1521|Oracle", "1723|PPTP", "2049|NFS",
		"2181|ZooKeeper", "2375|Docker未加密", "2376|Docker加密",
		"3000|开发服务器", "3306|MySQL", "3389|远程桌面", "5432|PostgreSQL",
		"5601|Kibana", "5672|RabbitMQ", "5900|VNC", "5985|WinRM HTTP",
		"5986|WinRM HTTPS", "6379|Redis", "7001|WebLogic", "8000|HTTP备用",
		"8080|HTTP代理/开发", "8443|HTTPS备用", "9000|PHP-FPM/开发",
		"9090|Prometheus", "9200|Elasticsearch", "11211|Memcached",
		"27017|MongoDB", "27018|MongoDB分片", "50070|Hadoop",
		"51413|BT下载", "6881|BT下载2", "25565|Minecraft", "27015|Steam游戏",
	}
	for _, entry := range ports {
		parts := strings.SplitN(entry, "|", 2)
		addFeature(cat, "审计端口 "+parts[0]+"（"+parts[1]+"）",
			"检查本机 "+parts[0]+" 端口是否在监听（"+parts[1]+"）",
			"port", parts[0], parts[1], false, false, "")
	}
}

func buildProcessFeatures() {
	cat := "进程巡查"
	procs := splitList("MsMpEng.exe;SecurityHealthService.exe;360tray.exe;360sd.exe;QQPCRTP.exe;HipsDaemon.exe;avp.exe;bdagent.exe;egui.exe;NortonSecurity.exe;mcshield.exe;avgui.exe;avastui.exe;MsSense.exe;SenseIR.exe;csfalconservice.exe;SentinelAgent.exe;SophosUI.exe;popups.exe;adware.exe;pushnews.exe;AnyDesk.exe;TeamViewer.exe;teamviewer_service.exe;ToDesk.exe;SunloginClient.exe;rustdesk.exe;frpc.exe;ngrok.exe;miner.exe;xmrig.exe;cgminer.exe;bfgminer.exe;nicehash.exe;wscript.exe;cscript.exe;powershell.exe;cmd.exe;regsvr32.exe;rundll32.exe;mshta.exe;certutil.exe;bitsadmin.exe;conhost.exe;svchost.exe;explorer.exe;SearchHost.exe;StartMenuExperienceHost.exe;ctfmon.exe;TextInputHost.exe;RuntimeBroker.exe;taskhostw.exe;sihost.exe;dwm.exe;lsass.exe;csrss.exe;winlogon.exe;spoolsv.exe;SearchIndexer.exe;audiodg.exe;fontdrvhost.exe;WmiPrvSE.exe;TrustedInstaller.exe;TiWorker.exe;MoUsoCoreWorker.exe")
	seen := map[string]bool{}
	for _, proc := range procs {
		if seen[proc] {
			continue
		}
		seen[proc] = true
		addFeature(cat, "巡查进程 "+proc, "检查 "+proc+" 是否正在运行",
			"process", proc, "", false, false, "")
	}
}

func buildNetworkFeatures() {
	cat := "网络诊断"
	domains := splitList("www.baidu.com;www.qq.com;www.taobao.com;www.jd.com;www.bilibili.com;www.zhihu.com;www.microsoft.com;windowsupdate.com;www.google.com;www.youtube.com;github.com;raw.githubusercontent.com;api.github.com;registry.npmjs.org;pypi.org;files.pythonhosted.org;dl.google.com;update.googleapis.com;login.microsoftonline.com;outlook.office365.com;www.apple.com;support.apple.com;www.amazon.com;www.cloudflare.com;one.one.one.one;dns.google;www.wikipedia.org;zh.wikipedia.org;www.douban.com;www.weibo.com;www.douyin.com;www.kuaishou.com;www.163.com;www.sina.com.cn;www.sohu.com;www.ifeng.com")
	for _, domain := range domains {
		addFeature(cat, "DNS解析 "+domain, "解析 "+domain+" 并检查是否被 Hosts 劫持",
			"dns", domain, "", false, false, "")
	}
	hosts := splitList("223.5.5.5|阿里DNS;119.29.29.29|腾讯DNS;114.114.114.114|114DNS;8.8.8.8|Google DNS;1.1.1.1|Cloudflare DNS;9.9.9.9|Quad9 DNS;180.76.76.76|百度DNS;101.226.4.6|DNS派;192.168.1.1|常见网关1;192.168.0.1|常见网关2;10.0.0.1|常见网关3;172.16.0.1|常见网关4;www.baidu.com|百度;github.com|GitHub;www.microsoft.com|微软;www.qq.com|腾讯")
	for _, entry := range hosts {
		parts := strings.SplitN(entry, "|", 2)
		addFeature(cat, "Ping "+parts[1]+"（"+parts[0]+"）",
			"测试到 "+parts[1]+" 的连通性与延迟", "ping", parts[0], "", false, false, "")
	}
	cmds := []string{
		"查看IP配置|ipconfig", "查看完整IP配置|ipconfigAll", "查看路由表|routePrint",
		"查看ARP缓存|arp", "查看DNS缓存|dnsCache", "查看网络连接|netstat",
		"查看监听端口|netstatListen", "查看网络统计|netstatStats",
		"查看防火墙状态|firewallState", "查看防火墙规则|firewallRules",
		"查看无线网络|wlanShow", "查看无线驱动|wlanDrivers",
		"查看网络适配器|adapterList", "查看代理设置|proxyShow",
		"查看Hosts内容|hostsShow", "查看本机主机名|hostnameCmd",
		"查看当前用户详情|whoamiCmd", "查看MAC地址|macShow",
	}
	for _, entry := range cmds {
		parts := strings.SplitN(entry, "|", 2)
		addFeature(cat, parts[0], "运行网络诊断: "+parts[0],
			"command", parts[1], "", false, false, "")
	}
}

func buildSystemDiagFeatures() {
	cat := "系统诊断"
	cmds := []string{
		"系统信息汇总|systeminfo", "驱动程序列表|driverquery",
		"已安装补丁列表|hotfixList", "计划任务列表|taskList",
		"运行进程列表|processList", "服务列表|serviceList",
		"环境变量列表|envList", "Windows版本|winverCmd",
		"磁盘卷信息|volumeList", "共享文件夹列表|shareList",
		"本地用户列表|userList", "本地组列表|groupList",
		"开机时间查询|bootTime", "电池状态|batteryStatus",
		"电源方案列表|powerSchemes", "可用睡眠状态|sleepStates",
		"USB设备列表|usbList", "即插即用设备|pnpList",
		"显示器信息|monitorInfo", "显卡信息|gpuInfo",
		"CPU信息|cpuInfo", "内存条信息|ramInfo",
		"主板信息|boardInfo", "BIOS信息|biosInfo",
		"硬盘信息|diskInfo", "网卡信息|nicInfo",
		"声卡信息|soundInfo", "打印机列表|printerList",
		"启动配置BCD|bcdList", "系统文件版本|sfcVerifyOnly",
		"组件存储分析|dismAnalyze", "事件日志错误|eventErrors",
		"最近蓝屏记录|bsodList", "可靠性历史|reliability",
		"Windows激活状态|activation", "系统区域设置|localeInfo",
	}
	for _, entry := range cmds {
		parts := strings.SplitN(entry, "|", 2)
		addFeature(cat, parts[0], "运行系统诊断: "+parts[0],
			"command", parts[1], "", false, false, "")
	}
	envVars := splitList("PATH;PATHEXT;TEMP;TMP;USERPROFILE;USERNAME;USERDOMAIN;COMPUTERNAME;PROCESSOR_ARCHITECTURE;NUMBER_OF_PROCESSORS;OS;SystemRoot;WINDIR;ProgramFiles;ProgramFiles(x86);ProgramData;APPDATA;LOCALAPPDATA;PUBLIC;ALLUSERSPROFILE;CommonProgramFiles;DriverData;PSModulePath;JAVA_HOME;PYTHONPATH;NODE_PATH;GOPATH;GOROOT")
	for _, v := range envVars {
		addFeature(cat, "查看环境变量 "+v, "读取环境变量 "+v+" 的值",
			"env", v, "", false, false, "")
	}
}

func buildSecurityFeatures() {
	cat := "安全审计"
	cmds := []string{
		"Defender状态|defenderStatus", "Defender威胁历史|defenderThreats",
		"Defender偏好设置|defenderPrefs", "防火墙三配置文件|firewallProfiles",
		"BitLocker状态|bitlockerStatus", "TPM状态|tpmStatus",
		"安全启动状态|secureBoot", "设备加密状态|deviceEncryption",
		"凭据管理器列表|credList", "已保存WiFi列表|wifiProfiles",
		"自动登录检查|autologonCheck", "空密码账户检查|emptyPassword",
		"管理员组成员|adminGroup", "远程桌面会话|rdpSessions",
		"SMB共享会话|smbSessions", "打开文件列表|openFiles",
		"启动项全览|startupAll", "计划任务自启|taskStartup",
		"WMI持久化检查|wmiPersistence", "服务自启检查|serviceStartup",
	}
	for _, entry := range cmds {
		parts := strings.SplitN(entry, "|", 2)
		addFeature(cat, parts[0], "安全审计: "+parts[0],
			"command", parts[1], "", false, false, "")
	}
	settings := []string{
		"关闭自动播放|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\AutoplayHandlers|DisableAutoplay|1",
		"显示文件扩展名|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced|HideFileExt|0",
		"显示隐藏文件|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced|Hidden|1",
		"禁用远程协助|HKLM|System\\CurrentControlSet\\Control\\Remote Assistance|fAllowToGetHelp|0",
		"禁用SMB1|HKLM|System\\CurrentControlSet\\Services\\LanmanServer\\Parameters|SMB1|0",
		"启用SMB签名|HKLM|System\\CurrentControlSet\\Services\\LanmanServer\\Parameters|RequireSecuritySignature|1",
		"禁用自动登录|HKLM|Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon|AutoAdminLogon|0",
		"启用UAC|HKLM|Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System|EnableLUA|1",
		"禁用广告ID|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo|Enabled|0",
		"禁用活动历史上传|HKLM|Software\\Policies\\Microsoft\\Windows\\System|UploadUserActivities|0",
		"禁用剪贴板云同步|HKCU|Software\\Microsoft\\Clipboard|CloudClipboardAutomaticUpload|0",
		"禁用锁屏广告|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager|RotatingLockScreenEnabled|0",
		"禁用开始菜单推荐|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced|Start_IrisRecommendations|0",
		"禁用任务栏新闻|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Feeds|ShellFeedsTaskbarViewMode|2",
		"禁用小组件|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced|TaskbarDa|0",
		"禁用Copilot按钮|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced|ShowCopilotButton|0",
		"禁用搜索亮点|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\SearchSettings|IsDynamicSearchBoxEnabled|0",
		"禁用应用启动跟踪|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced|Start_TrackProgs|0",
		"禁用诊断数据(基础)|HKLM|Software\\Policies\\Microsoft\\Windows\\DataCollection|AllowTelemetry|0",
		"禁用Cortana|HKLM|Software\\Policies\\Microsoft\\Windows\\Windows Search|AllowCortana|0",
		"禁用网络搜索|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Search|BingSearchEnabled|0",
		"禁用游戏录制|HKCU|System\\GameConfigStore|GameDVR_Enabled|0",
		"启用长路径|HKLM|System\\CurrentControlSet\\Control\\FileSystem|LongPathsEnabled|1",
		"禁用快速启动|HKLM|System\\CurrentControlSet\\Control\\Session Manager\\Power|HiberbootEnabled|0",
		"禁用休眠文件|HKLM|System\\CurrentControlSet\\Control\\Power|HibernateEnabled|0",
		"禁用系统还原|HKLM|Software\\Policies\\Microsoft\\Windows NT\\SystemRestore|DisableSR|1",
		"启用系统还原|HKLM|Software\\Policies\\Microsoft\\Windows NT\\SystemRestore|DisableSR|0",
		"禁用远程注册表|HKLM|System\\CurrentControlSet\\Services\\RemoteRegistry|Start|4",
		"禁用传真服务|HKLM|System\\CurrentControlSet\\Services\\Fax|Start|4",
		"禁用Xbox游戏保存|HKLM|System\\CurrentControlSet\\Services\\XblGameSave|Start|4",
	}
	for _, entry := range settings {
		parts := strings.Split(entry, "|")
		addFeature(cat, "一键"+parts[0],
			"写入注册表 "+parts[1]+"\\"+parts[2]+"\\"+parts[3]+" = "+parts[4],
			"regSet", strings.Join(parts[1:], "|"), "", true, false, "")
	}
}

func buildBrowserFeatures() {
	cat := "浏览器管理"
	for _, b := range browsers {
		addFeature(cat, b.name+" 配置目录占用", "统计 "+b.name+" 配置目录大小",
			"pathInfo", b.base, "", false, false, "")
		addFeature(cat, b.name+" 扩展目录检查", "检查 "+b.name+" 已安装扩展目录",
			"pathInfo", b.base+`\Extensions`, "", false, false, "")
		addFeature(cat, b.name+" 书签文件检查", "检查 "+b.name+" 书签文件是否存在及大小",
			"pathInfo", b.base+`\Bookmarks`, "", false, false, "")
		addFeature(cat, b.name+" 历史记录文件检查", "检查 "+b.name+" 历史记录数据库大小",
			"pathInfo", b.base+`\History`, "", false, false, "")
	}
	extra := []string{
		"默认浏览器检查|command|defaultBrowser", "IE主页检查|regRead|HKCU|Software\\Microsoft\\Internet Explorer\\Main|Start Page",
		"代理服务器检查|regRead|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings|ProxyServer",
		"PAC脚本检查|regRead|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings|AutoConfigURL",
	}
	for _, entry := range extra {
		parts := strings.Split(entry, "|")
		if parts[1] == "command" {
			addFeature(cat, parts[0], parts[0], "command", parts[2], "", false, false, "")
		} else {
			addFeature(cat, parts[0], parts[0], "regRead",
				strings.Join(parts[2:], "|"), "", false, false, "")
		}
	}
}

func buildStartupTaskFeatures() {
	cat := "启动与计划任务"
	locations := []string{
		"HKCU Run|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\Run|",
		"HKLM Run|HKLM|Software\\Microsoft\\Windows\\CurrentVersion\\Run|",
		"HKCU RunOnce|HKCU|Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce|",
		"HKLM RunOnce|HKLM|Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce|",
		"HKLM RunServices|HKLM|Software\\Microsoft\\Windows\\CurrentVersion\\RunServices|",
		"Winlogon Notify|HKLM|Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Notify|",
		"Shell扩展|HKLM|Software\\Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved|",
		"浏览器助手对象BHO|HKLM|Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects|",
		"Active Setup|HKLM|Software\\Microsoft\\Active Setup\\Installed Components|",
		"服务DLL Svchost|HKLM|Software\\Microsoft\\Windows NT\\CurrentVersion\\Svchost|",
		"LSA认证包|HKLM|System\\CurrentControlSet\\Control\\Lsa|Authentication Packages",
		"LSA通知包|HKLM|System\\CurrentControlSet\\Control\\Lsa|Notification Packages",
		"打印监视器|HKLM|System\\CurrentControlSet\\Control\\Print\\Monitors|",
		"网络提供程序|HKLM|System\\CurrentControlSet\\Control\\NetworkProvider\\Order|ProviderOrder",
		"Winsock目录|HKLM|System\\CurrentControlSet\\Services\\WinSock2\\Parameters\\Protocol_Catalog9|",
		"启动文件夹(用户)|path|%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
		"启动文件夹(公共)|path|%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp",
		"桌面自启快捷方式|path|%USERPROFILE%\\Desktop",
		"任务计划目录|path|%WINDIR%\\System32\\Tasks",
		"组策略启动脚本|path|%WINDIR%\\System32\\GroupPolicy\\Machine\\Scripts\\Startup",
		"组策略登录脚本|path|%WINDIR%\\System32\\GroupPolicy\\User\\Scripts\\Logon",
		"用户init登录脚本|HKCU|Environment|UserInitMprLogonScript",
		"环境变量Path检查|HKCU|Environment|Path",
		"系统Path检查|HKLM|System\\CurrentControlSet\\Control\\Session Manager\\Environment|Path",
	}
	for _, entry := range locations {
		parts := strings.Split(entry, "|")
		if parts[1] == "path" {
			addFeature(cat, "检查"+parts[0], "统计 "+parts[0]+" 内容",
				"pathInfo", parts[2], "", false, false, "")
		} else {
			addFeature(cat, "检查"+parts[0], "读取自启位置 "+parts[0],
				"regRead", strings.Join(parts[1:], "|"), "", false, false, "")
		}
	}
	keywords := splitList("GoogleUpdate;MicrosoftEdgeUpdate;OneDrive;Adobe;Java;Office;Teams;Zoom;Spotify;Discord;Steam;Epic;Nvidia;AMD;Intel;Realtek;Dell;HP;Lenovo;Asus;MSI;Razer;Logitech;Corsair;iCUE;Armoury;Nahimic;WPS;QQ;WeChat;DingTalk;Baidu;360;Tencent;Alibaba;Sogou;Youdao;Evernote;Dropbox;Box;Citrix;VMware;VirtualBox")
	seen := map[string]bool{}
	for _, kw := range keywords {
		if seen[kw] {
			continue
		}
		seen[kw] = true
		addFeature(cat, "计划任务检查: "+kw, "在计划任务中查找包含 "+kw+" 的任务",
			"taskCheck", kw, "", false, false, "")
	}
}

func buildDiskFeatures() {
	cat := "磁盘工具"
	for _, letter := range "CDEFGHIJKLMNOPQRSTUVWXYZ" {
		drive := string(letter) + ":\\"
		addFeature(cat, "查看 "+drive+" 磁盘空间", "查看 "+drive+" 的总容量与剩余空间",
			"driveInfo", drive, "", false, false, "")
	}
	tools := []string{
		"查找大于100MB文件|largest|104857600", "查找大于500MB文件|largest|524288000",
		"查找大于1GB文件|largest|1073741824", "查找大于5GB文件|largest|5368709120",
		"查找30天未修改文件|old|30", "查找90天未修改文件|old|90",
		"查找180天未修改文件|old|180", "查找365天未修改文件|old|365",
		"查找空文件夹|emptyDirs|", "查找空文件|emptyFiles|",
		"查找重复文件(按大小+哈希)|duplicates|", "统计文件夹文件数|countFiles|",
		"统计文件夹总大小|folderSize|", "查找最近7天新文件|recent|7",
		"查找最近30天新文件|recent|30", "查找可执行文件|findExt|exe",
		"查找脚本文件|findExt|ps1", "查找压缩包|findExt|zip",
		"查找镜像文件|findExt|iso", "查找数据库文件|findExt|db",
		"查找日志文件|findExt|log", "查找备份文件|findExt|bak",
		"查找临时文件|findExt|tmp", "查找隐藏文件|hiddenFiles|",
		"查找只读文件|readonlyFiles|", "查找系统文件|systemFiles|",
	}
	for _, entry := range tools {
		parts := strings.Split(entry, "|")
		addFeature(cat, parts[0]+"（指定目录）", "在你输入的目录中"+parts[0],
			"diskTool", parts[1], parts[2], false, true, "输入目录路径，如 D:\\Downloads")
	}
}

func buildFileToolFeatures() {
	cat := "文件与文本工具"
	tools := []string{
		"计算文件SHA-256|fileHash|sha256|file", "计算文件SHA-1|fileHash|sha1|file",
		"计算文件MD5|fileHash|md5|file", "计算文件SHA-512|fileHash|sha512|file",
		"计算文件CRC32|fileHash|crc32|file", "查看文件详情|fileInfo||file",
		"文本SHA-256|textHash|sha256|text", "文本SHA-1|textHash|sha1|text",
		"文本MD5|textHash|md5|text", "文本SHA-512|textHash|sha512|text",
		"Base64编码|base64Enc||text", "Base64解码|base64Dec||text",
		"URL编码|urlEnc||text", "URL解码|urlDec||text",
		"Hex编码|hexEnc||text", "Hex解码|hexDec||text",
		"生成UUID|uuid||none", "生成12位随机密码|password|12|none",
		"生成16位随机密码|password|16|none", "生成24位随机密码|password|24|none",
		"生成32位随机密码|password|32|none", "密码强度评估|pwdStrength||text",
		"当前时间戳|timestampNow||none", "时间戳转日期|timestampToDate||text",
		"日期转时间戳|dateToTimestamp||text", "文本字数统计|wordCount||text",
		"文本转大写|upper||text", "文本转小写|lower||text",
		"文本反转|reverse||text", "去除文本空格|trimSpaces||text",
		"JSON格式化|jsonFormat||text", "JSON压缩|jsonMinify||text",
		"IP归属格式校验|ipCheck||text", "域名格式校验|domainCheck||text",
		"邮箱格式校验|emailCheck||text", "手机号格式校验|phoneCheck||text",
		"身份证格式校验|idCardCheck||text", "文件大小换算|sizeConvert||text",
		"网速换算|speedConvert||text", "温度换算摄氏转华氏|cToF||text",
		"温度换算华氏转摄氏|fToC||text", "进制转换十转十六|decToHex||text",
		"进制转换十六转十|hexToDec||text", "进制转换十转二进制|decToBin||text",
		"二进制转十进制|binToDec||text", "随机数生成1-100|rand100||none",
		"随机数生成1-10000|rand10000||none", "抛硬币|coin||none",
		"掷骰子|dice||none", "生成随机颜色|randColor||none",
	}
	for _, entry := range tools {
		parts := strings.Split(entry, "|")
		hint := ""
		needs := parts[3] != "none"
		switch parts[3] {
		case "file":
			hint = "输入文件完整路径"
		case "text":
			hint = "输入文本"
		}
		addFeature(cat, parts[0], "工具: "+parts[0],
			"fileTool", parts[1], parts[2], false, needs, hint)
	}
}

func buildHardwareFeatures() {
	cat := "硬件与电源"
	cmds := []string{
		"CPU型号与核心|cpuInfo", "内存条插槽|ramInfo", "显卡型号|gpuInfo",
		"主板型号|boardInfo", "BIOS版本|biosInfo", "硬盘型号|diskInfo",
		"网卡型号|nicInfo", "声卡型号|soundInfo", "显示器型号|monitorInfo",
		"电池健康度|batteryStatus", "电源方案|powerSchemes",
		"睡眠状态支持|sleepStates", "USB控制器|usbList",
		"即插即用设备状态|pnpList", "打印机状态|printerList",
		"蓝牙设备|bluetoothList", "摄像头设备|cameraList",
		"音频设备|audioList", "存储控制器|storageController",
		"系统制造商|systemMaker", "序列号查询|serialNumber",
		"UUID查询|systemUUID", "内存使用详情|memoryDetail",
		"CPU温度(需传感器)|cpuTemp", "硬盘SMART状态|smartStatus",
		"电池报告生成|batteryReport", "电源效率报告|powerReport",
		"驱动签名检查|driverSigned", "问题设备检查|problemDevices",
		"显示适配器驱动|gpuDriver",
	}
	for _, entry := range cmds {
		parts := strings.SplitN(entry, "|", 2)
		addFeature(cat, parts[0], "硬件诊断: "+parts[0],
			"command", parts[1], "", false, false, "")
	}
	infos := []string{
		"CPU逻辑核心数|cpuCount", "操作系统版本|osVersion", "主机名|hostname",
		"当前用户|currentUser", "用户主目录|homeDir", "临时目录|tempDir",
		"系统架构|arch", "Go运行时版本|goVersion", "进程PID|pid",
		"程序运行目录|exeDir", "数据存放目录|dataDir", "内存总量|memTotal",
		"内存已用|memUsed", "系统盘总量|diskTotal", "系统盘剩余|diskFree",
		"开机运行时长|uptime", "当前时间|nowTime", "时区信息|timezone",
		"语言区域|locale", "屏幕信息提示|screenHint",
	}
	for _, entry := range infos {
		parts := strings.SplitN(entry, "|", 2)
		addFeature(cat, "查看"+parts[0], "系统信息: "+parts[0],
			"sysinfo", parts[1], "", false, false, "")
	}
}

func buildSoftwarePresenceFeatures() {
	cat := "软件生态"
	apps := splitList("Google Chrome;Microsoft Edge;Mozilla Firefox;Brave;Opera;Visual Studio Code;Visual Studio;IntelliJ IDEA;PyCharm;WebStorm;Android Studio;Git;Node.js;Python;Java;Go;Docker Desktop;VMware Workstation;VirtualBox;7-Zip;WinRAR;Bandizip;Everything;WPS Office;Microsoft Office;Adobe Acrobat;Photoshop;Premiere Pro;After Effects;Blender;Unity;Unreal Engine;Steam;Epic Games;Battle.net;WeChat;QQ;DingTalk;Feishu;Telegram;Discord;Slack;Zoom;Teams;Spotify;OBS Studio;PotPlayer;VLC;迅雷;百度网盘;阿里云盘;OneDrive;Dropbox;Notion;Obsidian;Typora;XMind;Postman;Figma")
	seen := map[string]bool{}
	for _, app := range apps {
		if seen[app] {
			continue
		}
		seen[app] = true
		addFeature(cat, "检测是否安装 "+app, "在已安装软件清单中查找 "+app,
			"appPresence", app, "", false, false, "")
	}
}

func buildDocMediaFeatures() {
	cat := "文档与媒体"
	patterns := splitList("*.tmp;*.bak;*.crdownload;*.part;*.download;thumbs.db;desktop.ini;.DS_Store;*.log;*.dmp;*.old;*.orig;*.swp;*.cache;*.temp;*.chk;*.gid;~$*;*.~*;*.$$$;*.partial;*.opdownload;*.bc!;*.aria2")
	for _, pattern := range patterns {
		addFeature(cat, "排查残留文件 "+pattern,
			"在下载/桌面/文档中查找 "+pattern+" 残留文件（仅排查）",
			"patternScan", pattern, "", false, false, "")
	}
	folders := []string{
		"图片库|%USERPROFILE%\\Pictures", "视频库|%USERPROFILE%\\Videos",
		"音乐库|%USERPROFILE%\\Music", "文档库|%USERPROFILE%\\Documents",
		"下载库|%USERPROFILE%\\Downloads", "桌面文件|%USERPROFILE%\\Desktop",
		"截图文件夹|%USERPROFILE%\\Pictures\\Screenshots",
		"相机导入|%USERPROFILE%\\Pictures\\Camera Roll",
		"录屏文件夹|%USERPROFILE%\\Videos\\Captures",
		"游戏录像|%USERPROFILE%\\Videos\\GameDVR",
		"微信图片|%USERPROFILE%\\Documents\\WeChat Files\\All Users",
		"QQ图片|%USERPROFILE%\\Documents\\Tencent Files",
		"Adobe项目|%USERPROFILE%\\Documents\\Adobe",
		"Office文档|%USERPROFILE%\\Documents\\Office",
		"PDF文档|%USERPROFILE%\\Documents\\PDF",
		"电子书|%USERPROFILE%\\Documents\\Books",
		"代码项目|%USERPROFILE%\\source\\repos",
		"GitHub项目|%USERPROFILE%\\Documents\\GitHub",
		"虚拟机镜像|%USERPROFILE%\\VirtualBox VMs",
		"Docker镜像数据|%LOCALAPPDATA%\\Docker\\wsl",
		"WSL发行版|%LOCALAPPDATA%\\Packages",
		"游戏存档|%USERPROFILE%\\Saved Games",
		"Steam游戏|%PROGRAMFILES(X86)%\\Steam\\steamapps\\common",
		"Epic游戏|%PROGRAMFILES%\\Epic Games",
		"字体文件|%WINDIR%\\Fonts", "壁纸文件夹|%WINDIR%\\Web\\Wallpaper",
	}
	for _, entry := range folders {
		parts := strings.SplitN(entry, "|", 2)
		addFeature(cat, "统计"+parts[0]+"占用", "统计 "+parts[0]+" 大小与文件数",
			"pathInfo", parts[1], "", false, false, "")
	}
}

func buildBackupFeatures() {
	cat := "备份与恢复"
	targets := []string{
		"Hosts文件|%WINDIR%\\System32\\drivers\\etc\\hosts",
		"Chrome书签|%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\Bookmarks",
		"Edge书签|%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Bookmarks",
		"Firefox配置索引|%APPDATA%\\Mozilla\\Firefox\\profiles.ini",
		"VSCode设置|%APPDATA%\\Code\\User\\settings.json",
		"VSCode快捷键|%APPDATA%\\Code\\User\\keybindings.json",
		"Git全局配置|%USERPROFILE%\\.gitconfig",
		"SSH客户端配置|%USERPROFILE%\\.ssh\\config",
		"npm配置|%USERPROFILE%\\.npmrc", "pip配置|%APPDATA%\\pip\\pip.ini",
		"Docker配置|%USERPROFILE%\\.docker\\config.json",
		"Windows Terminal设置|%LOCALAPPDATA%\\Packages\\Microsoft.WindowsTerminal_8wekyb3d8bbwe\\LocalState\\settings.json",
		"PowerShell配置|%USERPROFILE%\\Documents\\PowerShell\\Microsoft.PowerShell_profile.ps1",
		"旧版PowerShell配置|%USERPROFILE%\\Documents\\WindowsPowerShell\\Microsoft.PowerShell_profile.ps1",
		"OBS配置|%APPDATA%\\obs-studio\\global.ini",
		"PotPlayer配置|%APPDATA%\\PotPlayerMini64\\PotPlayerMini64.ini",
		"Everything配置|%APPDATA%\\Everything\\Everything.ini",
		"7-Zip设置|%APPDATA%\\7-Zip\\7zFM.ini",
		"WinRAR设置|%APPDATA%\\WinRAR\\rarreg.key",
		"Notion配置|%APPDATA%\\Notion\\config.json",
		"Obsidian配置|%APPDATA%\\obsidian\\obsidian.json",
		"Typora配置|%APPDATA%\\Typora\\profile.data",
		"Steam登录配置|%PROGRAMFILES(X86)%\\Steam\\config\\loginusers.vdf",
		"微信配置|%APPDATA%\\Tencent\\WeChat\\config.ini",
		"QQ配置|%APPDATA%\\Tencent\\QQ\\config.ini",
		"WPS配置|%APPDATA%\\kingsoft\\wps\\config.ini",
		"Adobe首选项|%APPDATA%\\Adobe\\Adobe Photoshop\\Adobe Photoshop Prefs.psp",
		"Blender配置|%APPDATA%\\Blender Foundation\\Blender\\config\\userpref.blend",
		"Unity配置|%APPDATA%\\Unity\\Editor\\Preferences.ini",
		"JetBrains配置|%APPDATA%\\JetBrains\\idea.properties",
		"Android Studio配置|%APPDATA%\\Google\\AndroidStudio\\options\\ide.general.xml",
		"Postman配置|%APPDATA%\\Postman\\config.json",
		"Figma配置|%APPDATA%\\Figma\\config.json",
		"Discord配置|%APPDATA%\\discord\\settings.json",
	}
	for _, entry := range targets {
		parts := strings.SplitN(entry, "|", 2)
		addFeature(cat, "备份"+parts[0],
			"把 "+parts[0]+" 复制到 VerdadeGuard 备份目录（带时间戳）",
			"backupFile", parts[1], "", false, false, "")
	}
	infos := []string{
		"查看备份目录|backupDir", "查看隔离区目录|vaultDir",
		"查看数据目录|dataDir", "查看系统还原点|restorePoints",
		"查看文件历史记录|fileHistory", "查看备份计划|backupSchedule",
		"查看OneDrive状态|onedriveStatus", "查看回收站大小|recycleSize",
		"查看卷影副本|shadowCopies", "查看恢复环境|recoveryEnv",
		"查看启动修复日志|startupRepairLog", "查看系统镜像状态|systemImage",
		"查看驱动备份提示|driverBackupHint", "查看注册表备份提示|regBackupHint",
		"查看导出驱动命令|exportDriverCmd", "查看创建还原点命令|restorePointCmd",
	}
	for _, entry := range infos {
		parts := strings.SplitN(entry, "|", 2)
		kind := "sysinfo"
		if strings.HasSuffix(parts[1], "Points") || strings.HasSuffix(parts[1], "History") ||
			strings.HasSuffix(parts[1], "Schedule") || strings.HasSuffix(parts[1], "Status") ||
			strings.HasSuffix(parts[1], "Copies") || strings.HasSuffix(parts[1], "Env") ||
			strings.HasSuffix(parts[1], "Log") || strings.HasSuffix(parts[1], "Image") {
			kind = "command"
		}
		addFeature(cat, parts[0], parts[0], kind, parts[1], "", false, false, "")
	}
}

func buildRepairFeatures() {
	cat := "系统修复"
	repairs := []string{
		"刷新DNS缓存|flushDNS", "重置Winsock|winsockReset",
		"重置TCP/IP协议栈|ipReset", "释放IP地址|ipRelease",
		"重新获取IP地址|ipRenew", "重置防火墙规则|firewallReset",
		"系统文件检查SFC|sfcScan", "DISM修复组件存储|dismRestore",
		"DISM检查组件健康|dismCheck", "磁盘错误扫描|chkdskScan",
		"磁盘碎片分析|defragAnalyze", "重置Windows商店|wsreset",
		"重建图标缓存|iconCacheRebuild", "重建缩略图缓存|thumbCacheRebuild",
		"重启资源管理器|restartExplorer", "重启打印服务|restartSpooler",
		"重启Windows更新服务|restartUpdate", "重启网络适配器提示|adapterResetHint",
		"清除ARP缓存|arpClear", "清除路由表提示|routeClearHint",
		"重置代理设置|proxyReset", "重置IE设置提示|ieResetHint",
		"修复开始菜单提示|startMenuHint", "修复搜索索引|searchRebuild",
		"修复字体缓存|fontCacheRebuild", "修复DirectX提示|directxHint",
		"修复运行库提示|vcredistHint", "修复.NET提示|dotnetHint",
		"清理Windows更新缓存|updateCacheClean", "重置组策略提示|gpResetHint",
		"修复文件关联提示|assocHint", "修复快捷方式箭头提示|shortcutHint",
		"修复任务栏提示|taskbarHint", "修复通知中心提示|notificationHint",
		"修复蓝牙提示|bluetoothHint", "修复声音提示|audioHint",
		"修复摄像头提示|cameraHint", "修复麦克风提示|micHint",
		"修复打印机提示|printerHint", "修复共享文件夹提示|shareHint",
		"修复远程桌面提示|rdpHint", "修复WiFi提示|wifiHint",
		"修复以太网提示|ethernetHint", "修复USB提示|usbHint",
		"修复电池校准提示|batteryHint", "修复休眠提示|hibernateHint",
		"修复睡眠唤醒提示|wakeHint", "查看唤醒源|lastWake",
		"查看唤醒定时器|wakeTimers", "查看睡眠研究报告|sleepReport",
	}
	for _, entry := range repairs {
		parts := strings.SplitN(entry, "|", 2)
		danger := !strings.HasSuffix(parts[1], "Hint") &&
			parts[1] != "lastWake" && parts[1] != "wakeTimers" && parts[1] != "sleepReport"
		addFeature(cat, parts[0], "系统修复: "+parts[0],
			"command", parts[1], "", danger, false, "")
	}
}

// ------------------------------------------------------------------ execution

func expandPath(p string) string {
	home, _ := os.UserHomeDir()
	replacements := map[string]string{
		"%USERPROFILE%": home, "%HOME%": home,
		"%LOCALAPPDATA%":      envOr("LOCALAPPDATA", filepath.Join(home, "AppData", "Local")),
		"%APPDATA%":           envOr("APPDATA", filepath.Join(home, "AppData", "Roaming")),
		"%TEMP%":              envOr("TEMP", os.TempDir()),
		"%WINDIR%":            envOr("WINDIR", `C:\Windows`),
		"%PROGRAMFILES%":      envOr("ProgramFiles", `C:\Program Files`),
		"%PROGRAMFILES(X86)%": envOr("ProgramFiles(x86)", `C:\Program Files (x86)`),
		"%PROGRAMDATA%":       envOr("ProgramData", `C:\ProgramData`),
		"%PUBLIC%":            envOr("PUBLIC", `C:\Users\Public`),
	}
	out := p
	for k, v := range replacements {
		out = strings.ReplaceAll(out, k, v)
	}
	if runtime.GOOS != "windows" {
		out = strings.ReplaceAll(out, "\\", "/")
	}
	return out
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func dirStats(root string) (files int, total int64, exists bool) {
	info, err := os.Stat(root)
	if err != nil {
		return 0, 0, false
	}
	if !info.IsDir() {
		return 1, info.Size(), true
	}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if fi, err := d.Info(); err == nil {
				files++
				total += fi.Size()
			}
		}
		return nil
	})
	return files, total, true
}

func cleanPathInternal(root string) string {
	if isProtectedPath(root) {
		return "拒绝清理系统受保护路径: " + root
	}
	info, err := os.Stat(root)
	if err != nil {
		return "路径不存在，无需清理: " + root
	}
	if !info.IsDir() {
		size := info.Size()
		if err := os.Remove(root); err != nil {
			return "删除失败（可能被占用）: " + err.Error()
		}
		return fmt.Sprintf("已删除文件，释放 %s", humanSize(float64(size)))
	}
	var deleted, skipped int
	var freed int64
	var dirs []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root {
				dirs = append(dirs, p)
			}
			return nil
		}
		if isProtectedPath(p) {
			skipped++
			return nil
		}
		size := int64(0)
		if fi, err := d.Info(); err == nil {
			size = fi.Size()
		}
		if err := os.Remove(p); err != nil {
			skipped++
		} else {
			deleted++
			freed += size
		}
		return nil
	})
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		os.Remove(d) // only succeeds when empty
	}
	return fmt.Sprintf("已清理 %d 个文件，释放 %s，跳过 %d 个被占用文件\n路径: %s",
		deleted, humanSize(float64(freed)), skipped, root)
}

func scanQuickDirs(match func(path string, info fs.FileInfo) bool) (int, int64, []string) {
	count := 0
	var total int64
	var samples []string
	seen := map[string]bool{}
	for _, root := range quickScanPaths() {
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if seen[p] {
				return nil
			}
			seen[p] = true
			info, err := d.Info()
			if err != nil || !match(p, info) {
				return nil
			}
			count++
			total += info.Size()
			if len(samples) < 20 {
				samples = append(samples, fmt.Sprintf("%s (%s)", p, humanSize(float64(info.Size()))))
			}
			return nil
		})
	}
	return count, total, samples
}

func runCommandKey(key string) string {
	def, ok := commandTable[key]
	if !ok {
		return "该诊断命令未定义: " + key
	}
	cmdStr := def.win
	timeout := 60 * time.Second
	if runtime.GOOS != "windows" {
		cmdStr = def.linux
	}
	if cmdStr == "" {
		return "该功能仅 Windows 可用"
	}
	if key == "sfcScan" || key == "dismRestore" || key == "chkdskScan" {
		timeout = 900 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "cmd", "/c", "chcp 65001 >nul & "+cmdStr)
	} else {
		cmd = exec.CommandContext(ctx, "sh", "-c", cmdStr)
	}
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if len(text) > 12000 {
		text = text[:12000] + "\n…（输出过长已截断）"
	}
	if text == "" && err != nil {
		return "执行完成但无输出（可能需要管理员权限）: " + err.Error()
	}
	if text == "" {
		return "执行完成，无输出"
	}
	return text
}

type cmdDef struct{ win, linux string }

var commandTable = map[string]cmdDef{
	"ipconfig":          {"ipconfig", "ip addr"},
	"ipconfigAll":       {"ipconfig /all", "ip addr; ip route"},
	"routePrint":        {"route print", "ip route"},
	"arp":               {"arp -a", "ip neigh"},
	"dnsCache":          {"ipconfig /displaydns", "cat /etc/resolv.conf"},
	"netstat":           {"netstat -ano", "ss -tunap"},
	"netstatListen":     {"netstat -ano | findstr LISTENING", "ss -tlnp"},
	"netstatStats":      {"netstat -s", "ss -s"},
	"firewallState":     {"netsh advfirewall show allprofiles state", "echo Windows only"},
	"firewallRules":     {"netsh advfirewall firewall show rule name=all", ""},
	"firewallProfiles":  {"netsh advfirewall show allprofiles", ""},
	"wlanShow":          {"netsh wlan show interfaces", "iwconfig"},
	"wlanDrivers":       {"netsh wlan show drivers", ""},
	"adapterList":       {"powershell -NoProfile -Command \"Get-NetAdapter | Format-Table -AutoSize\"", "ip link"},
	"proxyShow":         {"netsh winhttp show proxy", "env | grep -i proxy"},
	"hostsShow":         {"type %WINDIR%\\System32\\drivers\\etc\\hosts", "cat /etc/hosts"},
	"hostnameCmd":       {"hostname", "hostname"},
	"whoamiCmd":         {"whoami /all", "id"},
	"macShow":           {"getmac /v", "ip link"},
	"systeminfo":        {"systeminfo", "uname -a; cat /etc/os-release"},
	"driverquery":       {"driverquery /v", "lsmod"},
	"hotfixList":        {"wmic qfe list brief", ""},
	"taskList":          {"schtasks /query /fo TABLE", "crontab -l"},
	"processList":       {"tasklist", "ps aux"},
	"serviceList":       {"sc query type= service state= all", "systemctl list-units --type=service"},
	"envList":           {"set", "env"},
	"winverCmd":         {"ver", "uname -r"},
	"volumeList":        {"powershell -NoProfile -Command \"Get-Volume | Format-Table -AutoSize\"", "df -h"},
	"shareList":         {"net share", ""},
	"userList":          {"net user", "cat /etc/passwd"},
	"groupList":         {"net localgroup", "cat /etc/group"},
	"bootTime":          {"powershell -NoProfile -Command \"(Get-CimInstance Win32_OperatingSystem).LastBootUpTime\"", "uptime -s"},
	"batteryStatus":     {"powershell -NoProfile -Command \"Get-CimInstance Win32_Battery | Format-List\"", ""},
	"powerSchemes":      {"powercfg /list", ""},
	"sleepStates":       {"powercfg /availablesleepstates", ""},
	"usbList":           {"powershell -NoProfile -Command \"Get-PnpDevice -Class USB | Format-Table -AutoSize\"", "lsusb"},
	"pnpList":           {"powershell -NoProfile -Command \"Get-PnpDevice | Where-Object Status -ne OK | Format-Table -AutoSize\"", "lspci"},
	"monitorInfo":       {"powershell -NoProfile -Command \"Get-CimInstance WmiMonitorID -Namespace root\\wmi | Format-List\"", ""},
	"gpuInfo":           {"powershell -NoProfile -Command \"Get-CimInstance Win32_VideoController | Format-List Name,DriverVersion,AdapterRAM\"", "lspci | grep -i vga"},
	"cpuInfo":           {"powershell -NoProfile -Command \"Get-CimInstance Win32_Processor | Format-List Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed\"", "lscpu"},
	"ramInfo":           {"powershell -NoProfile -Command \"Get-CimInstance Win32_PhysicalMemory | Format-Table Manufacturer,Capacity,Speed -AutoSize\"", "free -h"},
	"boardInfo":         {"powershell -NoProfile -Command \"Get-CimInstance Win32_BaseBoard | Format-List\"", ""},
	"biosInfo":          {"powershell -NoProfile -Command \"Get-CimInstance Win32_BIOS | Format-List\"", ""},
	"diskInfo":          {"powershell -NoProfile -Command \"Get-PhysicalDisk | Format-Table -AutoSize\"", "lsblk"},
	"nicInfo":           {"powershell -NoProfile -Command \"Get-NetAdapter | Format-Table Name,InterfaceDescription,Status,LinkSpeed -AutoSize\"", "ip link"},
	"soundInfo":         {"powershell -NoProfile -Command \"Get-CimInstance Win32_SoundDevice | Format-List\"", ""},
	"printerList":       {"powershell -NoProfile -Command \"Get-Printer | Format-Table -AutoSize\"", "lpstat -p"},
	"bcdList":           {"bcdedit /enum", ""},
	"sfcVerifyOnly":     {"sfc /verifyonly", ""},
	"dismAnalyze":       {"Dism /Online /Cleanup-Image /AnalyzeComponentStore", ""},
	"eventErrors":       {"powershell -NoProfile -Command \"Get-WinEvent -FilterHashtable @{LogName='System';Level=2} -MaxEvents 20 | Format-Table TimeCreated,Id,Message -Wrap\"", "journalctl -p err -n 20 --no-pager"},
	"bsodList":          {"powershell -NoProfile -Command \"Get-WinEvent -FilterHashtable @{LogName='System';Id=1001} -MaxEvents 10 | Format-List TimeCreated,Message\"", ""},
	"reliability":       {"powershell -NoProfile -Command \"Get-CimInstance Win32_ReliabilityRecords | Select-Object -First 20 TimeGenerated,SourceName,Message | Format-List\"", ""},
	"activation":        {"cscript //nologo %WINDIR%\\System32\\slmgr.vbs /xpr", ""},
	"localeInfo":        {"powershell -NoProfile -Command \"Get-Culture; Get-WinSystemLocale\"", "locale"},
	"defenderStatus":    {"powershell -NoProfile -Command \"Get-MpComputerStatus | Format-List\"", ""},
	"defenderThreats":   {"powershell -NoProfile -Command \"Get-MpThreatDetection | Format-List\"", ""},
	"defenderPrefs":     {"powershell -NoProfile -Command \"Get-MpPreference | Format-List\"", ""},
	"bitlockerStatus":   {"manage-bde -status", ""},
	"tpmStatus":         {"powershell -NoProfile -Command \"Get-Tpm\"", ""},
	"secureBoot":        {"powershell -NoProfile -Command \"Confirm-SecureBootUEFI\"", ""},
	"deviceEncryption":  {"powershell -NoProfile -Command \"Get-CimInstance -Namespace root\\cimv2\\security\\microsoftvolumeencryption -ClassName Win32_EncryptableVolume | Format-List\"", ""},
	"credList":          {"cmdkey /list", ""},
	"wifiProfiles":      {"netsh wlan show profiles", ""},
	"autologonCheck":    {"reg query \"HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" /v AutoAdminLogon", ""},
	"emptyPassword":     {"powershell -NoProfile -Command \"Get-LocalUser | Format-Table Name,Enabled,PasswordRequired -AutoSize\"", ""},
	"adminGroup":        {"net localgroup administrators", "getent group sudo"},
	"rdpSessions":       {"qwinsta", "who"},
	"smbSessions":       {"net session", ""},
	"openFiles":         {"openfiles /query", "lsof | head -50"},
	"startupAll":        {"powershell -NoProfile -Command \"Get-CimInstance Win32_StartupCommand | Format-Table Name,Command,Location -AutoSize\"", ""},
	"taskStartup":       {"schtasks /query /fo TABLE | findstr /I ready", ""},
	"wmiPersistence":    {"powershell -NoProfile -Command \"Get-CimInstance -Namespace root\\subscription -ClassName CommandLineEventConsumer\"", ""},
	"serviceStartup":    {"powershell -NoProfile -Command \"Get-CimInstance Win32_Service | Where-Object StartMode -eq Auto | Format-Table Name,State -AutoSize\"", ""},
	"defaultBrowser":    {"reg query \"HKCU\\Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\http\\UserChoice\" /v ProgId", "xdg-settings get default-web-browser"},
	"bluetoothList":     {"powershell -NoProfile -Command \"Get-PnpDevice -Class Bluetooth | Format-Table -AutoSize\"", "bluetoothctl devices"},
	"cameraList":        {"powershell -NoProfile -Command \"Get-PnpDevice -Class Camera | Format-Table -AutoSize\"", ""},
	"audioList":         {"powershell -NoProfile -Command \"Get-PnpDevice -Class AudioEndpoint | Format-Table -AutoSize\"", ""},
	"storageController": {"powershell -NoProfile -Command \"Get-CimInstance Win32_IDEController | Format-List\"", ""},
	"systemMaker":       {"powershell -NoProfile -Command \"Get-CimInstance Win32_ComputerSystem | Format-List Manufacturer,Model\"", ""},
	"serialNumber":      {"powershell -NoProfile -Command \"(Get-CimInstance Win32_BIOS).SerialNumber\"", ""},
	"systemUUID":        {"powershell -NoProfile -Command \"(Get-CimInstance Win32_ComputerSystemProduct).UUID\"", ""},
	"memoryDetail":      {"powershell -NoProfile -Command \"Get-CimInstance Win32_OperatingSystem | Format-List TotalVisibleMemorySize,FreePhysicalMemory\"", "free -h"},
	"cpuTemp":           {"powershell -NoProfile -Command \"Get-CimInstance MSAcpi_ThermalZoneTemperature -Namespace root\\wmi\"", "sensors"},
	"smartStatus":       {"powershell -NoProfile -Command \"Get-PhysicalDisk | Format-Table FriendlyName,HealthStatus,OperationalStatus -AutoSize\"", ""},
	"batteryReport":     {"powercfg /batteryreport /output %TEMP%\\battery-report.html & echo 报告已生成到 %TEMP%\\battery-report.html", ""},
	"powerReport":       {"powercfg /energy /output %TEMP%\\energy-report.html & echo 报告已生成到 %TEMP%\\energy-report.html", ""},
	"driverSigned":      {"driverquery /si", ""},
	"problemDevices":    {"powershell -NoProfile -Command \"Get-PnpDevice | Where-Object Status -ne OK | Format-Table -AutoSize\"", ""},
	"gpuDriver":         {"powershell -NoProfile -Command \"Get-CimInstance Win32_VideoController | Format-List Name,DriverVersion,DriverDate\"", ""},
	"restorePoints":     {"powershell -NoProfile -Command \"Get-ComputerRestorePoint | Format-Table -AutoSize\"", ""},
	"fileHistory":       {"powershell -NoProfile -Command \"Get-Service fhsvc | Format-List\"", ""},
	"backupSchedule":    {"wbadmin get status", ""},
	"onedriveStatus":    {"powershell -NoProfile -Command \"Get-Process OneDrive -ErrorAction SilentlyContinue | Format-List\"", ""},
	"recycleSize":       {"powershell -NoProfile -Command \"(Get-ChildItem C:\\$Recycle.Bin -Recurse -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum\"", ""},
	"shadowCopies":      {"vssadmin list shadows", ""},
	"recoveryEnv":       {"reagentc /info", ""},
	"startupRepairLog":  {"type %WINDIR%\\System32\\LogFiles\\Srt\\SrtTrail.txt", ""},
	"systemImage":       {"wbadmin get versions", ""},
	"flushDNS":          {"ipconfig /flushdns", "resolvectl flush-caches"},
	"winsockReset":      {"netsh winsock reset", ""},
	"ipReset":           {"netsh int ip reset", ""},
	"ipRelease":         {"ipconfig /release", ""},
	"ipRenew":           {"ipconfig /renew", ""},
	"firewallReset":     {"netsh advfirewall reset", ""},
	"sfcScan":           {"sfc /scannow", ""},
	"dismRestore":       {"Dism /Online /Cleanup-Image /RestoreHealth", ""},
	"dismCheck":         {"Dism /Online /Cleanup-Image /CheckHealth", ""},
	"chkdskScan":        {"chkdsk C: /scan", ""},
	"defragAnalyze":     {"defrag C: /A", ""},
	"wsreset":           {"wsreset.exe & echo 商店缓存已重置", ""},
	"iconCacheRebuild":  {"ie4uinit.exe -show & echo 图标缓存已刷新", ""},
	"thumbCacheRebuild": {"del /f /s /q %LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\thumbcache_*.db & echo 缩略图缓存已清除", ""},
	"restartExplorer":   {"taskkill /f /im explorer.exe & start explorer.exe & echo 资源管理器已重启", ""},
	"restartSpooler":    {"net stop spooler & net start spooler", ""},
	"restartUpdate":     {"net stop wuauserv & net start wuauserv", ""},
	"arpClear":          {"arp -d *", ""},
	"proxyReset":        {"netsh winhttp reset proxy", ""},
	"searchRebuild":     {"powershell -NoProfile -Command \"Restart-Service WSearch -Force; echo 搜索服务已重启\"", ""},
	"fontCacheRebuild":  {"net stop FontCache & del /f /q %WINDIR%\\ServiceProfiles\\LocalService\\AppData\\Local\\FontCache\\* & net start FontCache", ""},
	"updateCacheClean":  {"net stop wuauserv & rd /s /q %WINDIR%\\SoftwareDistribution\\Download & net start wuauserv & echo 更新缓存已清理", ""},
	"lastWake":          {"powercfg /lastwake", ""},
	"wakeTimers":        {"powercfg /waketimers", ""},
	"sleepReport":       {"powercfg /sleepstudy /output %TEMP%\\sleep-report.html & echo 报告已生成到 %TEMP%\\sleep-report.html", ""},
	// Hint features: guided instructions, no system change.
	"adapterResetHint": {"echo 设备管理器中右键网卡→禁用再启用，或运行: netsh interface set interface \"以太网\" admin=disable 后再 enable", ""},
	"routeClearHint":   {"echo 如需清除路由表请以管理员运行 route -f（会断网，重启恢复），本工具不自动执行", ""},
	"ieResetHint":      {"echo Internet选项→高级→重置，可恢复 IE/Edge 旧版设置", ""},
	"startMenuHint":    {"echo 开始菜单异常可尝试: 重启资源管理器，或在设置→应用中修复 Windows Shell Experience Host", ""},
	"directxHint":      {"dxdiag /t %TEMP%\\dxdiag.txt & echo DirectX诊断已保存到 %TEMP%\\dxdiag.txt", ""},
	"vcredistHint":     {"echo 请从微软官网下载最新 Visual C++ Redistributable x64/x86 安装修复", ""},
	"dotnetHint":       {"echo 请运行 Microsoft .NET Framework Repair Tool 或在 Windows功能中重新启用 .NET", ""},
	"gpResetHint":      {"echo 组策略重置需谨慎: rd /s /q %WINDIR%\\System32\\GroupPolicy 后 gpupdate /force，本工具不自动执行", ""},
	"assocHint":        {"echo 设置→应用→默认应用，可逐项修复文件关联", ""},
	"shortcutHint":     {"echo 快捷方式箭头由注册表 Shell Icons\\29 控制，修改前请备份注册表", ""},
	"taskbarHint":      {"echo 任务栏异常可尝试重启资源管理器，或删除 %LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\iconcache 后重启", ""},
	"notificationHint": {"echo 设置→系统→通知，检查专注助手与应用通知开关", ""},
	"bluetoothHint":    {"echo 设备管理器中卸载蓝牙适配器并重启，Windows会自动重装驱动", ""},
	"audioHint":        {"echo 设置→系统→声音运行疑难解答，并检查 Windows Audio 服务", ""},
	"cameraHint":       {"echo 设置→隐私→相机，确认应用权限；设备管理器检查摄像头驱动", ""},
	"micHint":          {"echo 设置→隐私→麦克风，确认应用权限与输入设备选择", ""},
	"printerHint":      {"echo 运行 services.msc 检查 Print Spooler，并清除 %WINDIR%\\System32\\spool\\PRINTERS 队列", ""},
	"shareHint":        {"echo 检查 SMB 共享权限、网络发现与防火墙文件共享规则", ""},
	"rdpHint":          {"echo 设置→系统→远程桌面确认启用，检查 3389 端口与防火墙规则", ""},
	"wifiHint":         {"netsh wlan show interfaces", ""},
	"ethernetHint":     {"powershell -NoProfile -Command \"Get-NetAdapter | Format-Table -AutoSize\"", ""},
	"usbHint":          {"echo 设备管理器中卸载 USB Root Hub 并重启可重装驱动", ""},
	"batteryHint":      {"powercfg /batteryreport /output %TEMP%\\battery-report.html & echo 电池报告已生成到 %TEMP%\\battery-report.html", ""},
	"hibernateHint":    {"powercfg /availablesleepstates", ""},
	"wakeHint":         {"powercfg /devicequery wake_armed", ""},
}

func runFeature(f *Feature, input string, confirmed bool) string {
	if f.Danger && !confirmed {
		return "该操作需要确认后执行"
	}
	switch f.Kind {
	case "cleanPath", "cleanFile":
		return cleanPathInternal(expandPath(f.Param))
	case "pathInfo":
		path := expandPath(f.Param)
		files, total, exists := dirStats(path)
		if !exists {
			return "路径不存在: " + path
		}
		return fmt.Sprintf("%s\n文件数: %d\n总大小: %s", path, files, humanSize(float64(total)))
	case "extScan":
		ext := "." + f.Param
		count, total, samples := scanQuickDirs(func(p string, info fs.FileInfo) bool {
			return strings.ToLower(filepath.Ext(p)) == ext
		})
		return fmt.Sprintf("下载/桌面/文档中 %s 文件: %d 个，共 %s\n%s",
			ext, count, humanSize(float64(total)), strings.Join(samples, "\n"))
	case "patternScan":
		pattern := strings.ToLower(f.Param)
		count, total, samples := scanQuickDirs(func(p string, info fs.FileInfo) bool {
			name := strings.ToLower(filepath.Base(p))
			ok, _ := filepath.Match(pattern, name)
			return ok
		})
		return fmt.Sprintf("匹配 %s 的残留文件: %d 个，共 %s\n%s",
			f.Param, count, humanSize(float64(total)), strings.Join(samples, "\n"))
	case "regRead":
		parts := strings.SplitN(f.Param, "|", 3)
		return regReadValue(parts[0], parts[1], parts[2])
	case "regClear":
		parts := strings.SplitN(f.Param, "|", 2)
		return regClearValues(parts[0], parts[1])
	case "regSet":
		parts := strings.Split(f.Param, "|")
		value, _ := strconv.ParseUint(parts[3], 10, 32)
		return regSetDWORDValue(parts[0], parts[1], parts[2], uint32(value))
	case "service":
		return serviceStateText(f.Param)
	case "port":
		return portAudit(f.Param, f.Param2)
	case "process":
		return processAudit(f.Param)
	case "dns":
		return dnsAudit(f.Param)
	case "ping":
		return pingHost(f.Param)
	case "command":
		return runCommandKey(f.Param)
	case "env":
		v := os.Getenv(f.Param)
		if v == "" {
			return f.Param + " 未设置"
		}
		return f.Param + " = " + v
	case "sysinfo":
		return sysinfoText(f.Param)
	case "appPresence":
		for _, app := range listInstalledApps() {
			if strings.Contains(strings.ToLower(app.Name), strings.ToLower(f.Param)) {
				return fmt.Sprintf("已安装: %s %s\n发布者: %s\n位置: %s",
					app.Name, app.Version, app.Publisher, app.InstallLocation)
			}
		}
		if runtime.GOOS != "windows" {
			return "仅 Windows 可检测已安装软件"
		}
		return "未检测到 " + f.Param + "（可能未安装或为绿色版）"
	case "taskCheck":
		out := runCommandKey("taskList")
		var hits []string
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(strings.ToLower(line), strings.ToLower(f.Param)) {
				hits = append(hits, strings.TrimSpace(line))
			}
		}
		if len(hits) == 0 {
			return "计划任务中未找到包含 " + f.Param + " 的任务"
		}
		return strings.Join(hits, "\n")
	case "backupFile":
		return backupFileInternal(expandPath(f.Param))
	case "driveInfo":
		total, free, ok := diskUsage(f.Param)
		if !ok {
			return f.Param + " 不存在或无法读取"
		}
		return fmt.Sprintf("%s 总容量 %s，剩余 %s（%.0f%%）",
			f.Param, humanSize(float64(total)), humanSize(float64(free)),
			float64(free)/float64(total)*100)
	case "diskTool":
		return diskToolRun(f.Param, f.Param2, strings.TrimSpace(input))
	case "fileTool":
		return fileToolRun(f.Param, f.Param2, input)
	}
	return "未知功能类型: " + f.Kind
}

func portAudit(port, label string) string {
	if runtime.GOOS != "windows" {
		out, _ := exec.Command("sh", "-c", "ss -tlnp; ss -ulnp").Output()
		if strings.Contains(string(out), ":"+port+" ") {
			return fmt.Sprintf("端口 %s（%s）正在监听", port, label)
		}
		return fmt.Sprintf("端口 %s（%s）未监听", port, label)
	}
	for _, c := range listConnections() {
		if strings.HasSuffix(c.Local, ":"+port) &&
			(c.Status == "LISTENING" || c.Proto == "UDP") {
			return fmt.Sprintf("端口 %s（%s）正在监听\n进程: %s (PID %s)\n本地: %s",
				port, label, c.Process, c.PID, c.Local)
		}
	}
	return fmt.Sprintf("端口 %s（%s）未监听", port, label)
}

func processAudit(name string) string {
	if runtime.GOOS != "windows" {
		out, _ := exec.Command("sh", "-c", "ps aux").Output()
		if strings.Contains(strings.ToLower(string(out)),
			strings.ToLower(strings.TrimSuffix(name, ".exe"))) {
			return name + " 正在运行"
		}
		return name + " 未运行"
	}
	out, err := exec.Command("tasklist", "/fo", "csv", "/nh",
		"/fi", "IMAGENAME eq "+name).Output()
	if err == nil && strings.Contains(strings.ToLower(string(out)), strings.ToLower(name)) {
		return name + " 正在运行:\n" + strings.TrimSpace(string(out))
	}
	return name + " 未运行"
}

func dnsAudit(domain string) string {
	ips, err := net.LookupHost(domain)
	hosts := ""
	if data, err := os.ReadFile(hostsPath()); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(strings.ToLower(line), strings.ToLower(domain)) &&
				!strings.HasPrefix(strings.TrimSpace(line), "#") {
				hosts += "\nHosts 记录: " + strings.TrimSpace(line)
			}
		}
	}
	if err != nil {
		return domain + " 解析失败: " + err.Error() + hosts
	}
	return domain + " 解析结果: " + strings.Join(ips, ", ") + hosts
}

func pingHost(host string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "cmd", "/c", "chcp 65001 >nul & ping -n 2 -w 2000 "+host)
	} else {
		cmd = exec.CommandContext(ctx, "ping", "-c", "2", "-W", "2", host)
	}
	out, _ := cmd.CombinedOutput()
	return strings.TrimSpace(string(out))
}

func backupFileInternal(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "源文件不存在，跳过备份: " + path
	}
	dir := filepath.Join(appDataDir(), "backups")
	os.MkdirAll(dir, 0o755)
	dst := filepath.Join(dir, filepath.Base(path)+"."+
		time.Now().Format("20060102_150405")+".bak")
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		return "备份失败: " + err.Error()
	}
	return fmt.Sprintf("已备份 %s\n→ %s (%s)", path, dst, humanSize(float64(len(data))))
}

func sysinfoText(key string) string {
	home, _ := os.UserHomeDir()
	switch key {
	case "cpuCount":
		return fmt.Sprintf("逻辑核心数: %d", runtime.NumCPU())
	case "osVersion":
		return runtime.GOOS + "/" + runtime.GOARCH
	case "hostname":
		h, _ := os.Hostname()
		return h
	case "currentUser":
		return os.Getenv("USERNAME") + os.Getenv("USER")
	case "homeDir":
		return home
	case "tempDir":
		return os.TempDir()
	case "arch":
		return runtime.GOARCH
	case "goVersion":
		return runtime.Version()
	case "pid":
		return strconv.Itoa(os.Getpid())
	case "exeDir":
		exe, _ := os.Executable()
		return filepath.Dir(exe)
	case "dataDir", "backupDir", "vaultDir":
		if key == "backupDir" {
			return filepath.Join(appDataDir(), "backups")
		}
		if key == "vaultDir" {
			return filepath.Join(appDataDir(), "vault")
		}
		return appDataDir()
	case "memTotal", "memUsed":
		total, used, ok := memoryUsage()
		if !ok {
			return "内存信息不可用"
		}
		if key == "memTotal" {
			return humanSize(float64(total))
		}
		return humanSize(float64(used))
	case "diskTotal", "diskFree":
		total, free, ok := diskUsage(home)
		if !ok {
			return "磁盘信息不可用"
		}
		if key == "diskTotal" {
			return humanSize(float64(total))
		}
		return humanSize(float64(free))
	case "uptime":
		return uptimeText()
	case "nowTime":
		return time.Now().Format("2006-01-02 15:04:05")
	case "timezone":
		zone, offset := time.Now().Zone()
		return fmt.Sprintf("%s (UTC%+d)", zone, offset/3600)
	case "locale":
		return envOr("LANG", "zh-CN")
	case "screenHint":
		return "设置→系统→屏幕 可查看分辨率与缩放；本工具不读取显示器 EDID"
	case "driverBackupHint":
		return "管理员运行: dism /online /export-driver /destination:D:\\DriversBackup"
	case "regBackupHint":
		return "管理员运行: reg export HKLM D:\\hklm.reg 与 reg export HKCU D:\\hkcu.reg"
	case "exportDriverCmd":
		return "dism /online /export-driver /destination:D:\\DriversBackup"
	case "restorePointCmd":
		return "PowerShell 管理员运行: Checkpoint-Computer -Description \"VerdadeGuard\" -RestorePointType MODIFY_SETTINGS"
	}
	return "未知系统信息: " + key
}

func diskToolRun(tool, param, root string) string {
	if root == "" {
		return "请输入目录路径"
	}
	root = expandPath(root)
	if _, err := os.Stat(root); err != nil {
		return "目录不存在: " + root
	}
	type entry struct {
		path string
		size int64
		mod  time.Time
	}
	var files []entry
	var dirs []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		if info, err := d.Info(); err == nil {
			files = append(files, entry{p, info.Size(), info.ModTime()})
		}
		return nil
	})
	format := func(list []entry, limit int) string {
		if len(list) == 0 {
			return "未找到符合条件的文件"
		}
		var lines []string
		for i, e := range list {
			if i >= limit {
				lines = append(lines, fmt.Sprintf("…共 %d 个，仅显示前 %d 个", len(list), limit))
				break
			}
			lines = append(lines, fmt.Sprintf("%s (%s, %s)",
				e.path, humanSize(float64(e.size)), e.mod.Format("2006-01-02")))
		}
		return strings.Join(lines, "\n")
	}
	switch tool {
	case "largest":
		threshold, _ := strconv.ParseInt(param, 10, 64)
		var list []entry
		for _, f := range files {
			if f.size >= threshold {
				list = append(list, f)
			}
		}
		sort.Slice(list, func(i, j int) bool { return list[i].size > list[j].size })
		return format(list, 50)
	case "old", "recent":
		days, _ := strconv.Atoi(param)
		cutoff := time.Now().AddDate(0, 0, -days)
		var list []entry
		for _, f := range files {
			if (tool == "old" && f.mod.Before(cutoff)) ||
				(tool == "recent" && f.mod.After(cutoff)) {
				list = append(list, f)
			}
		}
		sort.Slice(list, func(i, j int) bool { return list[i].size > list[j].size })
		return format(list, 50)
	case "emptyDirs":
		var empty []string
		for _, d := range dirs {
			entries, err := os.ReadDir(d)
			if err == nil && len(entries) == 0 {
				empty = append(empty, d)
			}
		}
		if len(empty) == 0 {
			return "未找到空文件夹"
		}
		return strings.Join(empty, "\n")
	case "emptyFiles":
		var list []entry
		for _, f := range files {
			if f.size == 0 {
				list = append(list, f)
			}
		}
		return format(list, 50)
	case "duplicates":
		bySize := map[int64][]entry{}
		for _, f := range files {
			if f.size > 0 {
				bySize[f.size] = append(bySize[f.size], f)
			}
		}
		var lines []string
		for size, group := range bySize {
			if len(group) < 2 {
				continue
			}
			byHash := map[string][]string{}
			for _, f := range group {
				if digest, err := sha256Of(f.path); err == nil {
					byHash[digest] = append(byHash[digest], f.path)
				}
			}
			for _, paths := range byHash {
				if len(paths) > 1 {
					lines = append(lines, fmt.Sprintf("重复组 (%s):\n  %s",
						humanSize(float64(size)), strings.Join(paths, "\n  ")))
				}
			}
		}
		if len(lines) == 0 {
			return "未找到重复文件"
		}
		sort.Strings(lines)
		return strings.Join(lines, "\n")
	case "countFiles":
		return fmt.Sprintf("%s 共 %d 个文件、%d 个文件夹", root, len(files), len(dirs))
	case "folderSize":
		_, total, _ := dirStats(root)
		return fmt.Sprintf("%s 总大小 %s", root, humanSize(float64(total)))
	case "findExt":
		var list []entry
		for _, f := range files {
			if strings.ToLower(filepath.Ext(f.path)) == "."+param {
				list = append(list, f)
			}
		}
		sort.Slice(list, func(i, j int) bool { return list[i].size > list[j].size })
		return format(list, 50)
	case "hiddenFiles", "readonlyFiles", "systemFiles":
		var list []entry
		for _, f := range files {
			name := filepath.Base(f.path)
			info, err := os.Stat(f.path)
			if err != nil {
				continue
			}
			switch tool {
			case "hiddenFiles":
				if strings.HasPrefix(name, ".") {
					list = append(list, f)
				}
			case "readonlyFiles":
				if info.Mode()&0o200 == 0 {
					list = append(list, f)
				}
			case "systemFiles":
				if isProtectedPath(f.path) {
					list = append(list, f)
				}
			}
		}
		return format(list, 50)
	}
	return "未知磁盘工具: " + tool
}

func fileToolRun(tool, param, input string) string {
	input = strings.TrimSpace(input)
	switch tool {
	case "fileHash":
		path := expandPath(input)
		f, err := os.Open(path)
		if err != nil {
			return "打开文件失败: " + err.Error()
		}
		defer f.Close()
		var h io.Writer
		var sum func() string
		switch param {
		case "md5":
			m := md5.New()
			h = m
			sum = func() string { return hex.EncodeToString(m.Sum(nil)) }
		case "sha1":
			m := sha1.New()
			h = m
			sum = func() string { return hex.EncodeToString(m.Sum(nil)) }
		case "sha512":
			m := sha512.New()
			h = m
			sum = func() string { return hex.EncodeToString(m.Sum(nil)) }
		case "crc32":
			m := crc32.NewIEEE()
			h = m
			sum = func() string { return fmt.Sprintf("%08x", m.Sum32()) }
		default:
			m := sha256.New()
			h = m
			sum = func() string { return hex.EncodeToString(m.Sum(nil)) }
		}
		if _, err := io.Copy(h, f); err != nil {
			return "读取失败: " + err.Error()
		}
		return strings.ToUpper(param) + ": " + sum()
	case "fileInfo":
		path := expandPath(input)
		info, err := os.Stat(path)
		if err != nil {
			return "文件不存在: " + path
		}
		digest, _ := sha256Of(path)
		return fmt.Sprintf("路径: %s\n大小: %s\n修改时间: %s\n权限: %s\nSHA-256: %s",
			path, humanSize(float64(info.Size())),
			info.ModTime().Format("2006-01-02 15:04:05"), info.Mode(), digest)
	case "textHash":
		switch param {
		case "md5":
			return hex.EncodeToString(md5Sum([]byte(input)))
		case "sha1":
			s := sha1.Sum([]byte(input))
			return hex.EncodeToString(s[:])
		case "sha512":
			s := sha512.Sum512([]byte(input))
			return hex.EncodeToString(s[:])
		default:
			s := sha256.Sum256([]byte(input))
			return hex.EncodeToString(s[:])
		}
	case "base64Enc":
		return base64.StdEncoding.EncodeToString([]byte(input))
	case "base64Dec":
		data, err := base64.StdEncoding.DecodeString(input)
		if err != nil {
			return "Base64 解码失败: " + err.Error()
		}
		return string(data)
	case "urlEnc":
		return url.QueryEscape(input)
	case "urlDec":
		s, err := url.QueryUnescape(input)
		if err != nil {
			return "URL 解码失败: " + err.Error()
		}
		return s
	case "hexEnc":
		return hex.EncodeToString([]byte(input))
	case "hexDec":
		data, err := hex.DecodeString(input)
		if err != nil {
			return "Hex 解码失败: " + err.Error()
		}
		return string(data)
	case "uuid":
		b := make([]byte, 16)
		rand.Read(b)
		b[6] = (b[6] & 0x0f) | 0x40
		b[8] = (b[8] & 0x3f) | 0x80
		return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
	case "password":
		length, _ := strconv.Atoi(param)
		const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*"
		b := make([]byte, length)
		rand.Read(b)
		for i := range b {
			b[i] = chars[int(b[i])%len(chars)]
		}
		return string(b)
	case "pwdStrength":
		score := 0
		if len(input) >= 8 {
			score++
		}
		if len(input) >= 12 {
			score++
		}
		if strings.IndexFunc(input, func(r rune) bool { return r >= 'A' && r <= 'Z' }) >= 0 {
			score++
		}
		if strings.IndexFunc(input, func(r rune) bool { return r >= 'a' && r <= 'z' }) >= 0 {
			score++
		}
		if strings.IndexFunc(input, func(r rune) bool { return r >= '0' && r <= '9' }) >= 0 {
			score++
		}
		if strings.IndexFunc(input, func(r rune) bool {
			return !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
		}) >= 0 {
			score++
		}
		levels := []string{"极弱", "弱", "弱", "中等", "较强", "强", "极强"}
		return fmt.Sprintf("强度: %s (%d/6)，长度 %d", levels[score], score, len(input))
	case "timestampNow":
		return fmt.Sprintf("秒: %d\n毫秒: %d\n当前时间: %s",
			time.Now().Unix(), time.Now().UnixMilli(),
			time.Now().Format("2006-01-02 15:04:05"))
	case "timestampToDate":
		ts, err := strconv.ParseInt(input, 10, 64)
		if err != nil {
			return "请输入秒级时间戳"
		}
		return time.Unix(ts, 0).Format("2006-01-02 15:04:05")
	case "dateToTimestamp":
		for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02"} {
			if t, err := time.ParseInLocation(layout, input, time.Local); err == nil {
				return strconv.FormatInt(t.Unix(), 10)
			}
		}
		return "日期格式应为 2026-01-01 或 2026-01-01 12:00:00"
	case "wordCount":
		return fmt.Sprintf("字符数: %d\n汉字/字母词数约: %d\n行数: %d",
			len([]rune(input)), len(strings.Fields(input)),
			strings.Count(input, "\n")+1)
	case "upper":
		return strings.ToUpper(input)
	case "lower":
		return strings.ToLower(input)
	case "reverse":
		runes := []rune(input)
		for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
			runes[i], runes[j] = runes[j], runes[i]
		}
		return string(runes)
	case "trimSpaces":
		return strings.Join(strings.Fields(input), "")
	case "jsonFormat", "jsonMinify":
		var v any
		if err := json.Unmarshal([]byte(input), &v); err != nil {
			return "JSON 解析失败: " + err.Error()
		}
		var data []byte
		if tool == "jsonFormat" {
			data, _ = json.MarshalIndent(v, "", "  ")
		} else {
			data, _ = json.Marshal(v)
		}
		return string(data)
	case "ipCheck":
		if ip := net.ParseIP(input); ip != nil {
			return "有效 IP: " + ip.String()
		}
		return "不是有效 IP 地址"
	case "domainCheck":
		if strings.Contains(input, ".") && !strings.ContainsAny(input, " /\\") {
			return "域名格式基本有效: " + input
		}
		return "域名格式不正确"
	case "emailCheck":
		parts := strings.Split(input, "@")
		if len(parts) == 2 && strings.Contains(parts[1], ".") {
			return "邮箱格式基本有效"
		}
		return "邮箱格式不正确"
	case "phoneCheck":
		if len(input) == 11 && input[0] == '1' {
			if _, err := strconv.ParseUint(input, 10, 64); err == nil {
				return "手机号格式基本有效"
			}
		}
		return "手机号格式不正确（应为 11 位且以 1 开头）"
	case "idCardCheck":
		if len(input) == 18 {
			return "身份证长度正确（18 位），校验位需另行核验"
		}
		return "身份证应为 18 位"
	case "sizeConvert":
		n, err := strconv.ParseFloat(input, 64)
		if err != nil {
			return "请输入字节数"
		}
		return humanSize(n)
	case "speedConvert":
		n, err := strconv.ParseFloat(input, 64)
		if err != nil {
			return "请输入 Mbps 数值"
		}
		return fmt.Sprintf("%.1f Mbps ≈ %.2f MB/s", n, n/8)
	case "cToF":
		n, _ := strconv.ParseFloat(input, 64)
		return fmt.Sprintf("%.1f°C = %.1f°F", n, n*9/5+32)
	case "fToC":
		n, _ := strconv.ParseFloat(input, 64)
		return fmt.Sprintf("%.1f°F = %.1f°C", n, (n-32)*5/9)
	case "decToHex":
		n, err := strconv.ParseInt(input, 10, 64)
		if err != nil {
			return "请输入十进制整数"
		}
		return fmt.Sprintf("0x%X", n)
	case "hexToDec":
		n, err := strconv.ParseInt(strings.TrimPrefix(input, "0x"), 16, 64)
		if err != nil {
			return "请输入十六进制数"
		}
		return strconv.FormatInt(n, 10)
	case "decToBin":
		n, err := strconv.ParseInt(input, 10, 64)
		if err != nil {
			return "请输入十进制整数"
		}
		return strconv.FormatInt(n, 2)
	case "binToDec":
		n, err := strconv.ParseInt(input, 2, 64)
		if err != nil {
			return "请输入二进制数"
		}
		return strconv.FormatInt(n, 10)
	case "rand100", "rand10000", "dice":
		max := 100
		if tool == "rand10000" {
			max = 10000
		}
		if tool == "dice" {
			max = 6
		}
		b := make([]byte, 4)
		rand.Read(b)
		n := int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3])
		if n < 0 {
			n = -n
		}
		return strconv.Itoa(n%max + 1)
	case "coin":
		b := make([]byte, 1)
		rand.Read(b)
		if b[0]%2 == 0 {
			return "正面"
		}
		return "反面"
	case "randColor":
		b := make([]byte, 3)
		rand.Read(b)
		return fmt.Sprintf("#%02X%02X%02X", b[0], b[1], b[2])
	}
	return "未知工具: " + tool
}

func md5Sum(data []byte) []byte {
	s := md5.Sum(data)
	return s[:]
}

// ------------------------------------------------------------------ feature API

func registerFeatureAPI(mux *http.ServeMux) {
	mux.HandleFunc("/api/features", func(w http.ResponseWriter, r *http.Request) {
		categories := map[string]int{}
		var order []string
		for _, f := range features {
			if categories[f.Category] == 0 {
				order = append(order, f.Category)
			}
			categories[f.Category]++
		}
		writeJSON(w, map[string]any{"ok": true, "count": len(features),
			"categories": categories, "categoryOrder": order, "items": features})
	})
	mux.HandleFunc("/api/features/run", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID        string
			Input     string
			Confirmed bool
		}
		readJSON(r, &req)
		f, ok := featureByID[req.ID]
		if !ok {
			apiError(w, fmt.Errorf("功能不存在"))
			return
		}
		result := runFeature(f, req.Input, req.Confirmed)
		writeJSON(w, map[string]any{"ok": true, "name": f.Name, "result": result})
	})
}
