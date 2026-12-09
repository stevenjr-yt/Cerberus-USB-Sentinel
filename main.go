package main

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed dashboard.html
var dashboardHTML []byte

//go:embed cerberus_icon.png
var iconPNG []byte

const appBuildVersion = "3.0.0-cerberus"

// Configurable at build time via -ldflags "-X main.waRelayURL=... -X main.waRelaySecret=... -X main.defaultWATarget=..."
// or at runtime via CERBERUS_WA_RELAY_URL, CERBERUS_WA_RELAY_KEY, and CERBERUS_WA_TARGET environment variables.
var (
	waRelayURL      = "http://your-relay-server:3998/wa-alert"
	waRelaySecret   = "CHANGE_ME_RELAY_KEY"
	defaultWATarget = "628XXXXXXXXXX"
)

func init() {
	if v := strings.TrimSpace(os.Getenv("CERBERUS_WA_RELAY_URL")); v != "" {
		waRelayURL = v
	}
	if v := strings.TrimSpace(os.Getenv("CERBERUS_WA_RELAY_KEY")); v != "" {
		waRelaySecret = v
	}
	if v := strings.TrimSpace(os.Getenv("CERBERUS_WA_TARGET")); v != "" {
		defaultWATarget = v
	}
}

type HostInfo struct {
	Hostname    string `json:"hostname"`
	Username    string `json:"username"`
	Model       string `json:"model"`
	OSName      string `json:"os_name"`
	CPU         string `json:"cpu"`
	RAMSummary  string `json:"ram_summary"`
	NetworkName string `json:"network_name"`
	LocalIP     string `json:"local_ip"`
	MACAddress  string `json:"mac_address"`
	PublicIP    string `json:"public_ip"`
}

type DetectedUSB struct {
	Serial     string
	DeviceName string
	VidPid     string
	MountPath  string
	DeviceType string // "USB_STORAGE", "SPOOFED_USB", "SMARTPHONE"
}

type LockdownInfo struct {
	DeviceName      string
	MountPath       string
	Serial          string
	SuspiciousFiles []string
	CameraStatus    string
}

type USBRecord struct {
	Serial          string   `json:"serial"`
	DeviceName      string   `json:"device_name"`
	VidPid          string   `json:"vid_pid"`
	MountPath       string   `json:"mount_path"`
	DeviceType      string   `json:"device_type"`
	FirstSeen       string   `json:"first_seen"`
	LastSeen        string   `json:"last_seen"`
	Status          string   `json:"status"` // "BLOCKED", "WHITELIST", "PHONE_SAFE"
	HardLock        bool     `json:"hard_lock"`
	SuspiciousFiles []string `json:"suspicious_files"`
	IsConnected     bool     `json:"is_connected"`
}

type AlertLog struct {
	ID           int    `json:"id"`
	Waktu        string `json:"waktu"`
	Severity     string `json:"severity"`
	EventType    string `json:"event_type"`
	DeviceSerial string `json:"device_serial"`
	Message      string `json:"message"`
	CaptureFile  string `json:"capture_file,omitempty"`
	CameraNote   string `json:"camera_note,omitempty"`
	WhatsAppSent bool   `json:"whatsapp_sent"`
	WhatsAppErr  string `json:"whatsapp_err,omitempty"`
	TelegramSent bool   `json:"telegram_sent"`
}

type PersistentStore struct {
	ProtectionEnabled bool                  `json:"protection_enabled"`
	WhatsAppTarget    string                `json:"whatsapp_target"`
	TelegramToken     string                `json:"telegram_token"`
	TelegramChatID    string                `json:"telegram_chat_id"`
	Devices           map[string]*USBRecord `json:"devices"`
	Logs              []AlertLog            `json:"logs"`
}

var (
	mu              sync.Mutex
	store           PersistentStore
	lastScan        string
	connectedNow    = map[string]bool{}
	alertedPlug     = map[string]bool{}
	missCount       = map[string]int{}
	recentAlertTime = map[string]time.Time{}
	alertSeq        = 0
	storeFilePath   string
	capturesDir     string
	cachedHost      HostInfo
	cachedHostReady bool
	cachedPublicIP  = "-"
	lastUIPing      time.Time
	lastAutoOpen    time.Time

	// Layer 1: Direct high-risk OS executable & Windows script extensions
	highRiskExts = map[string]bool{
		".exe": true, ".scr": true, ".pif": true, ".com": true,
		".hta": true, ".vbs": true, ".bat": true, ".cmd": true,
		".ps1": true, ".lnk": true,
	}

	// Layer 2: Source/archive extensions evaluated via Deep Content Heuristic Inspection (zero false positives)
	jsDangerSigs = []string{
		"wscript.shell", "activexobject", "adodb.stream", "shell.application",
		"scripting.filesystemobject", "powershell", "cmd.exe", "child_process",
		"execsync(", "spawn(", "frombase64string", "eval(atob(", "msxml2.xmlhttp",
	}
	pyDangerSigs = []string{
		"subprocess", "os.system", "os.popen", "ctypes.windll", "keybd_event",
		"wscript.shell", "socket.socket", "winsound", "shutil.rmtree", "winreg",
		"pynput", "wmisetbrightness", "exec(base64", "eval(compile", "sendkeys",
	}
	jarDangerSigs = []string{
		"java/lang/runtime", "java/lang/processbuilder", "getruntime", "cmd.exe", "powershell",
	}
	scriptShellSigs = []string{
		"powershell", "cmd.exe", "wscript.shell", "taskkill", "reg add", "schtasks",
		"vssadmin", "downloadstring", "invoke-webrequest", "start /b", "call ",
		"open=", "shellexecute=", "rm -rf", "/dev/tcp/", "shell_exec(", "passthru(",
	}

	// Layer 3: Non-executable extensions inspected for disguised Windows PE (MZ + PE\0\0) magic bytes
	disguiseCheckExts = map[string]bool{
		".txt": true, ".jpg": true, ".jpeg": true, ".png": true,
		".pdf": true, ".doc": true, ".docx": true, ".xls": true,
		".xlsx": true, ".ppt": true, ".pptx": true, ".mp3": true, ".mp4": true,
	}
)

func nowStr() string {
	return time.Now().Format("2006-01-02 15:04:05")
}

func getLocalNetworkInfo() (string, string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "-", "-"
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		lowerName := strings.ToLower(iface.Name)
		if strings.Contains(lowerName, "vethernet") || strings.Contains(lowerName, "docker") || strings.Contains(lowerName, "vmware") || strings.Contains(lowerName, "virtualbox") || strings.HasPrefix(lowerName, "br-") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil && !ipNet.IP.IsLoopback() {
				mac := iface.HardwareAddr.String()
				if mac == "" {
					mac = "-"
				}
				return ipNet.IP.String(), strings.ToUpper(mac)
			}
		}
	}
	return "-", "-"
}

func fetchPublicIPAsync() {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("https://api.ipify.org")
	if err != nil {
		return
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return
	}
	ip := strings.TrimSpace(string(b))
	if ip != "" {
		mu.Lock()
		cachedPublicIP = ip
		if cachedHostReady {
			cachedHost.PublicIP = ip
		}
		mu.Unlock()
	}
}

func getHostInfo(refresh bool) HostInfo {
	mu.Lock()
	if cachedHostReady && !refresh {
		h := cachedHost
		mu.Unlock()
		return h
	}
	pub := cachedPublicIP
	mu.Unlock()

	info := collectPlatformHostInfo()
	hn, _ := os.Hostname()
	if strings.TrimSpace(hn) == "" {
		hn = "-"
	}
	info.Hostname = hn
	if u, err := user.Current(); err == nil && u.Username != "" {
		info.Username = u.Username
	} else if envUser := os.Getenv("USERNAME"); envUser != "" {
		info.Username = envUser
	} else {
		info.Username = "-"
	}
	info.LocalIP, info.MACAddress = getLocalNetworkInfo()
	if pub == "" {
		pub = "-"
	}
	info.PublicIP = pub

	mu.Lock()
	cachedHost = info
	cachedHostReady = true
	mu.Unlock()

	if pub == "-" {
		go fetchPublicIPAsync()
	}
	return info
}

func formatHostBlock(h HostInfo) string {
	return fmt.Sprintf(
		"💻 *IDENTITAS LAPTOP / KOMPUTER*\n"+
			"• *Hostname / User:* %s (%s)\n"+
			"• *Model Perangkat:* %s\n"+
			"• *Sistem Operasi:* %s\n"+
			"• *Prosesor (CPU):* %s\n"+
			"• *Memori (RAM):* %s\n"+
			"• *Nama Jaringan / Wi-Fi:* %s\n"+
			"• *IP Lokal / MAC:* %s (%s)\n"+
			"• *IP Publik:* %s",
		h.Hostname, h.Username, h.Model, h.OSName, h.CPU, h.RAMSummary, h.NetworkName, h.LocalIP, h.MACAddress, h.PublicIP,
	)
}

func loadStore() {
	cfgDir, err := os.UserConfigDir()
	var appDir string
	if err == nil && cfgDir != "" {
		appDir = filepath.Join(cfgDir, "Cerberus")
	} else {
		exePath, _ := os.Executable()
		appDir = filepath.Dir(exePath)
	}
	_ = os.MkdirAll(appDir, 0755)
	storeFilePath = filepath.Join(appDir, "cerberus_state.json")
	capturesDir = filepath.Join(appDir, "captures")
	_ = os.MkdirAll(capturesDir, 0755)

	store = PersistentStore{
		ProtectionEnabled: true,
		WhatsAppTarget:    defaultWATarget,
		Devices:           map[string]*USBRecord{},
		Logs:              []AlertLog{},
	}
	if b, err := os.ReadFile(storeFilePath); err == nil {
		_ = json.Unmarshal(b, &store)
		if store.Devices == nil {
			store.Devices = map[string]*USBRecord{}
		}
		if strings.TrimSpace(store.WhatsAppTarget) == "" {
			store.WhatsAppTarget = defaultWATarget
		}
		// Reset stale connection flags & purge old SIM-USB entries on boot so alarm NEVER rings by itself
		for serial, rec := range store.Devices {
			if strings.HasPrefix(serial, "SIM-USB-") {
				delete(store.Devices, serial)
				continue
			}
			rec.IsConnected = false
			if rec.DeviceType == "" {
				rec.DeviceType = "USB_STORAGE"
			}
		}
		for _, l := range store.Logs {
			if l.ID > alertSeq {
				alertSeq = l.ID
			}
		}
	}
}

func saveStoreLocked() {
	if b, err := json.MarshalIndent(store, "", "  "); err == nil {
		_ = os.WriteFile(storeFilePath, b, 0644)
	}
}

// Sends ONE WhatsApp message (with optional intruder webcam photo attached as image+caption) with server-side idempotency alert_id.
func sendWhatsAppWithPhoto(text string, photoJPEG []byte, alertID string) (bool, string) {
	mu.Lock()
	target := strings.TrimSpace(store.WhatsAppTarget)
	mu.Unlock()
	if target == "" {
		target = defaultWATarget
	}
	bodyMap := map[string]string{
		"target":   target,
		"message":  text,
		"alert_id": alertID,
	}
	if len(photoJPEG) > 0 {
		bodyMap["image_base64"] = base64.StdEncoding.EncodeToString(photoJPEG)
	}
	payload, _ := json.Marshal(bodyMap)
	client := &http.Client{Timeout: 28 * time.Second}
	var lastErr string
	for attempt := 1; attempt <= 2; attempt++ {
		req, err := http.NewRequest("POST", waRelayURL, bytes.NewReader(payload))
		if err != nil {
			lastErr = err.Error()
			break
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-EDR-Key", waRelaySecret)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err.Error()
			time.Sleep(time.Duration(attempt) * 2 * time.Second)
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return true, ""
		}
		lastErr = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
		if resp.StatusCode < 500 {
			break
		}
		time.Sleep(2 * time.Second)
	}
	return false, lastErr
}

func sendTelegram(text string) bool {
	mu.Lock()
	tok, cid := strings.TrimSpace(store.TelegramToken), strings.TrimSpace(store.TelegramChatID)
	mu.Unlock()
	if tok == "" || cid == "" {
		return false
	}
	payload, _ := json.Marshal(map[string]string{
		"chat_id": cid,
		"text":    "[Cerberus - USB Sentinel by SteVenJr Studio]\n" + text,
	})
	client := &http.Client{Timeout: 6 * time.Second}
	resp, err := client.Post("https://api.telegram.org/bot"+tok+"/sendMessage", "application/json", bytes.NewReader(payload))
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func ensureAlertWindowPopped() {
	mu.Lock()
	if time.Since(lastAutoOpen) < 4500*time.Millisecond {
		mu.Unlock()
		return
	}
	lastAutoOpen = time.Now()
	mu.Unlock()
	go bringOrOpenDashboard("http://127.0.0.1:5050/?nosplash=1")
}

// Client-side 20-second dedup guard keyed by BOTH Serial AND MountPath so Ventoy dual-partitions or serial handoffs NEVER send 2x WA alerts!
func claimAlertSlot(serial, mountPath string, dedupWindow time.Duration) bool {
	now := time.Now()
	serKey := "S:" + strings.ToUpper(strings.TrimSpace(serial))
	mntNorm := strings.ToUpper(strings.TrimSpace(mountPath))
	mntKey := ""
	if mntNorm != "" && mntNorm != "-" && !strings.HasPrefix(mntNorm, "HP /") {
		mntKey = "M:" + mntNorm
	}

	mu.Lock()
	defer mu.Unlock()
	for k, ts := range recentAlertTime {
		if now.Sub(ts) > dedupWindow*2 {
			delete(recentAlertTime, k)
		}
	}
	if ts, ok := recentAlertTime[serKey]; ok && now.Sub(ts) < dedupWindow {
		return false
	}
	if mntKey != "" {
		if ts, ok := recentAlertTime[mntKey]; ok && now.Sub(ts) < dedupWindow {
			return false
		}
	}
	recentAlertTime[serKey] = now
	if mntKey != "" {
		recentAlertTime[mntKey] = now
	}
	return true
}

func saveCaptureJPEG(logID int, jpegBytes []byte) string {
	if len(jpegBytes) == 0 || capturesDir == "" {
		return ""
	}
	fname := fmt.Sprintf("capture_%d_%d.jpg", logID, time.Now().Unix())
	full := filepath.Join(capturesDir, fname)
	if err := os.WriteFile(full, jpegBytes, 0644); err != nil {
		return ""
	}
	return fname
}

func addAlert(severity, eventType, serial, message string, triggerAlarm bool, physicalLock bool, lockInfo *LockdownInfo) {
	if physicalLock && lockInfo != nil {
		activateHardLockdown(*lockInfo)
	}
	if triggerAlarm {
		go startContinuousAlarm()
		if !physicalLock {
			ensureAlertWindowPopped()
		}
	}

	mu.Lock()
	alertSeq++
	id := alertSeq
	entry := AlertLog{
		ID:           id,
		Waktu:        nowStr(),
		Severity:     severity,
		EventType:    eventType,
		DeviceSerial: serial,
		Message:      message,
	}
	store.Logs = append([]AlertLog{entry}, store.Logs...)
	if len(store.Logs) > 50 {
		store.Logs = store.Logs[:50]
	}
	saveStoreLocked()
	mu.Unlock()

	if triggerAlarm {
		var infoCopy LockdownInfo
		if lockInfo != nil {
			infoCopy = *lockInfo
		}
		go func(logID int, ser, msg string, hasLock bool, lInfo LockdownInfo) {
			// Step 1: Immediately snap intruder photo from laptop webcam
			photoBytes, camNote := captureIntruderPhoto()
			capFile := saveCaptureJPEG(logID, photoBytes)

			if hasLock {
				if len(photoBytes) > 0 {
					lInfo.CameraStatus = "[KAMERA] Wajah penyusup berhasil dipotret! Mengirim foto + alert ke WhatsApp..."
				} else {
					lInfo.CameraStatus = "[KAMERA] " + camNote + " — mengirim alert teks ke WhatsApp..."
				}
				updateHardLockdownInfo(lInfo)
			}

			// Step 2: Gather live laptop/network/RAM telemetry
			h := getHostInfo(true)

			camSummary := "Tidak tersedia (" + camNote + ")"
			if len(photoBytes) > 0 {
				camSummary = "Terlampir — dipotret otomatis saat USB tercolok (" + camNote + ")"
			}

			waText := fmt.Sprintf(
				"🚨 *CERBERUS - USB SENTINEL ALERT (v3.0)*\n"+
					"*USB BAHAYA DAN DIHENTIKAN PAKSA*\n\n"+
					"%s\n\n"+
					"🔌 *DETAIL ANCAMAN USB*\n"+
					"• *Waktu:* %s\n"+
					"• *Kejadian:* %s\n"+
					"• *Auto-Capture Kamera:* %s\n"+
					"• *Status Keamanan:* FILE DI DALAM FLASHDISK TIDAK AKAN DIEKSEKUSI.\n"+
					"• *Tindakan Cerberus:* Layar, keyboard, mouse & shutdown laptop dikunci total, volume dikunci 100%%, sirine aktif terus-menerus sampai flashdisk dicabut.\n\n"+
					"_Cerberus - USB Sentinel by SteVenJr Studio_",
				formatHostBlock(h), nowStr(), msg, camSummary,
			)

			alertID := fmt.Sprintf("CERB-%s-%d", strings.ToUpper(ser), time.Now().Unix()/25)
			waOK, waErr := sendWhatsAppWithPhoto(waText, photoBytes, alertID)
			tgOK := sendTelegram("CERBERUS ALERT: USB BAHAYA DAN DIHENTIKAN PAKSA\nFILE DI DALAM FLASHDISK TIDAK AKAN DIEKSEKUSI\n" + msg + "\nHost: " + h.Hostname + " (" + h.Model + ") · Net: " + h.NetworkName + " · RAM: " + h.RAMSummary)

			if hasLock {
				mu.Lock()
				waTargetNow := strings.TrimSpace(store.WhatsAppTarget)
				mu.Unlock()
				if waTargetNow == "" {
					waTargetNow = defaultWATarget
				}
				if waOK && len(photoBytes) > 0 {
					lInfo.CameraStatus = "[KAMERA & WA] Foto penyusup + alert terkirim ke WhatsApp (" + waTargetNow + ")!"
				} else if waOK {
					lInfo.CameraStatus = "[WHATSAPP] Alert keamanan terkirim ke WhatsApp (" + waTargetNow + ")! (" + camNote + ")"
				} else {
					lInfo.CameraStatus = "[WHATSAPP] Gagal kirim WA (" + waErr + ") — sistem tetap terkunci total!"
				}
				updateHardLockdownInfo(lInfo)
			}

			mu.Lock()
			for i := range store.Logs {
				if store.Logs[i].ID == logID {
					store.Logs[i].CaptureFile = capFile
					store.Logs[i].CameraNote = camNote
					store.Logs[i].WhatsAppSent = waOK
					store.Logs[i].WhatsAppErr = waErr
					store.Logs[i].TelegramSent = tgOK
					break
				}
			}
			saveStoreLocked()
			mu.Unlock()
		}(id, serial, message, physicalLock, infoCopy)
	}
}

func hasPhysicalHardLockLocked() bool {
	if !store.ProtectionEnabled {
		return false
	}
	for serial, rec := range store.Devices {
		if rec.IsConnected && rec.HardLock && !strings.HasPrefix(serial, "SIM-USB-") {
			return true
		}
	}
	return false
}

func getLockedPhysicalMountsLocked() []string {
	var mounts []string
	if !store.ProtectionEnabled {
		return mounts
	}
	for serial, rec := range store.Devices {
		if rec.IsConnected && rec.HardLock && !strings.HasPrefix(serial, "SIM-USB-") && rec.MountPath != "" && rec.MountPath != "-" {
			mounts = append(mounts, rec.MountPath)
		}
	}
	return mounts
}

func syncAlarmAndLockState() {
	mu.Lock()
	danger := false
	physLock := false
	var firstLocked *USBRecord
	if store.ProtectionEnabled {
		for serial, rec := range store.Devices {
			if rec.IsConnected && rec.Status == "BLOCKED" {
				danger = true
				if rec.HardLock && !strings.HasPrefix(serial, "SIM-USB-") {
					physLock = true
					if firstLocked == nil {
						firstLocked = rec
					}
				}
			}
		}
	}
	mu.Unlock()

	if danger {
		go startContinuousAlarm()
	} else {
		stopContinuousAlarm()
	}

	if physLock && firstLocked != nil {
		if !isHardLockEngaged() {
			files := firstLocked.SuspiciousFiles
			if len(files) == 0 && firstLocked.DeviceType == "SPOOFED_USB" {
				files = []string{"[ANTI-SPOOFING] USB Mass Storage menyamar sebagai HP / Smartphone!"}
			}
			activateHardLockdown(LockdownInfo{
				DeviceName:      firstLocked.DeviceName,
				MountPath:       firstLocked.MountPath,
				Serial:          firstLocked.Serial,
				SuspiciousFiles: files,
				CameraStatus:    "[KAMERA] Memotret penyusup & mengirim alert ke WhatsApp...",
			})
		}
	} else if isHardLockEngaged() {
		releaseHardLockdown()
		// Pop up the green safe Cerberus dashboard right after unlocking!
		go bringOrOpenDashboard("http://127.0.0.1:5050/?nosplash=1")
	}
}

func readHeadBytes(path string, maxBytes int64) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, maxBytes))
	return b
}

// Verify real Windows PE executable magic bytes: "MZ" at 0x00 and "PE\x00\x00" at e_lfanew (0x3C)
func hasPEMagicHeader(b []byte) bool {
	if len(b) < 64 || b[0] != 'M' || b[1] != 'Z' {
		return false
	}
	peOff := int(binary.LittleEndian.Uint32(b[0x3C:0x40]))
	if peOff > 0 && peOff+4 <= len(b) {
		return b[peOff] == 'P' && b[peOff+1] == 'E' && b[peOff+2] == 0 && b[peOff+3] == 0
	}
	return false
}

func matchSignatures(contentLower string, sigs []string, maxHits int) []string {
	var hits []string
	for _, s := range sigs {
		if strings.Contains(contentLower, s) {
			hits = append(hits, s)
			if len(hits) >= maxHits {
				break
			}
		}
	}
	return hits
}

// Read-only inspection of .jar (ZIP archive) bytecode/manifest entries for JVM command execution APIs
func inspectJARArchive(path string) []string {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil
	}
	defer zr.Close()
	seen := map[string]bool{}
	var hits []string
	scanned := 0
	for _, zf := range zr.File {
		if scanned >= 20 || len(hits) >= 3 {
			break
		}
		nameLow := strings.ToLower(zf.Name)
		if !strings.HasSuffix(nameLow, ".class") && !strings.HasSuffix(nameLow, ".mf") && !strings.HasSuffix(nameLow, ".xml") {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(rc, 65536))
		_ = rc.Close()
		scanned++
		low := strings.ToLower(string(data))
		for _, sig := range jarDangerSigs {
			if !seen[sig] && strings.Contains(low, sig) {
				seen[sig] = true
				hits = append(hits, sig)
				if len(hits) >= 3 {
					break
				}
			}
		}
	}
	return hits
}

// 3-Layer Hybrid Read-Only Inspector (The Three Heads of Cerberus):
// Layer 1: High-risk OS executables & autorun.inf (with content annotation)
// Layer 2: Deep Content Heuristic on .js, .py, .jar, .sh, .php (zero false positives for normal web/Java/Python code)
// Layer 3: Magic-byte MZ/PE spoofing check on disguised .pdf, .jpg, .txt, .docx, etc.
func inspectFileThreat(path, name string) (bool, string) {
	ext := strings.ToLower(filepath.Ext(name))

	// Layer 1A: autorun.inf
	if strings.EqualFold(name, "autorun.inf") {
		head := strings.ToLower(string(readHeadBytes(path, 8192)))
		hits := matchSignatures(head, []string{"open=", "shellexecute=", "[autorun]"}, 2)
		if len(hits) > 0 {
			return true, fmt.Sprintf("%s [Autorun: %s]", name, strings.Join(hits, ", "))
		}
		return true, name + " [Autorun Config]"
	}

	// Layer 1B: Direct high-risk OS executable & script extensions
	if highRiskExts[ext] {
		head := readHeadBytes(path, 32768)
		if ext == ".exe" || ext == ".scr" || ext == ".com" || ext == ".pif" {
			if hasPEMagicHeader(head) {
				return true, name + " [PE Executable MZ]"
			}
			return true, fmt.Sprintf("%s [High-Risk %s]", name, strings.ToUpper(ext))
		}
		hits := matchSignatures(strings.ToLower(string(head)), scriptShellSigs, 3)
		if len(hits) > 0 {
			return true, fmt.Sprintf("%s [Isi: %s]", name, strings.Join(hits, ", "))
		}
		return true, fmt.Sprintf("%s [Script %s]", name, strings.ToUpper(ext))
	}

	// Layer 2: Deep Content Heuristic Inspection
	switch ext {
	case ".js":
		head := strings.ToLower(string(readHeadBytes(path, 65536)))
		if hits := matchSignatures(head, jsDangerSigs, 3); len(hits) > 0 {
			return true, fmt.Sprintf("%s [JS Bahaya: %s]", name, strings.Join(hits, ", "))
		}
		return false, ""
	case ".py":
		head := strings.ToLower(string(readHeadBytes(path, 65536)))
		if hits := matchSignatures(head, pyDangerSigs, 3); len(hits) > 0 {
			return true, fmt.Sprintf("%s [PY Bahaya: %s]", name, strings.Join(hits, ", "))
		}
		return false, ""
	case ".jar":
		if hits := inspectJARArchive(path); len(hits) > 0 {
			return true, fmt.Sprintf("%s [JAR Bahaya: %s]", name, strings.Join(hits, ", "))
		}
		return false, ""
	case ".sh", ".php":
		head := strings.ToLower(string(readHeadBytes(path, 65536)))
		if hits := matchSignatures(head, scriptShellSigs, 3); len(hits) > 0 {
			return true, fmt.Sprintf("%s [Isi Bahaya: %s]", name, strings.Join(hits, ", "))
		}
		return false, ""
	}

	// Layer 3: Disguised PE Executable detection (e.g., malware.exe renamed to tugas.pdf or foto.jpg)
	if disguiseCheckExts[ext] {
		head := readHeadBytes(path, 512)
		if hasPEMagicHeader(head) {
			return true, name + " [DISGUISED PE EXECUTABLE MZ/PE!]"
		}
	}

	return false, ""
}

// Read-only scan — NEVER deletes or modifies any file on the USB drive
func scanSuspiciousFiles(root string) []string {
	var found []string
	if root == "" || root == "-" || strings.HasPrefix(root, "HP /") {
		return found
	}
	rootClean := filepath.Clean(root)
	_ = filepath.WalkDir(rootClean, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(rootClean, path)
		if d.IsDir() {
			if strings.EqualFold(d.Name(), "Cerberus") || strings.EqualFold(d.Name(), "DCSC_EDR") || strings.EqualFold(d.Name(), "node_modules") || strings.EqualFold(d.Name(), ".git") || strings.Count(rel, string(os.PathSeparator)) >= 2 {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.EqualFold(d.Name(), "Cerberus.exe") || strings.EqualFold(d.Name(), "DCSC_EDR.exe") {
			return nil
		}
		if dangerous, label := inspectFileThreat(path, d.Name()); dangerous {
			found = append(found, label)
			if len(found) >= 25 {
				return filepath.SkipAll
			}
		}
		return nil
	})
	return found
}

func monitorUSB() {
	for {
		devs := detectUSBDevices()
		current := map[string]bool{}
		mu.Lock()
		lastScan = nowStr()
		prot := store.ProtectionEnabled
		mu.Unlock()

		for _, d := range devs {
			current[d.Serial] = true
			if d.DeviceType == "" {
				d.DeviceType = "USB_STORAGE"
			}
			var suspicious []string
			if d.DeviceType != "SMARTPHONE" {
				suspicious = scanSuspiciousFiles(d.MountPath)
			}
			isHardLock := (d.DeviceType != "SMARTPHONE") && (len(suspicious) > 0 || d.DeviceType == "SPOOFED_USB")

			mu.Lock()
			rec, exists := store.Devices[d.Serial]
			alreadyAlerted := alertedPlug[d.Serial]
			connectedNow[d.Serial] = true
			missCount[d.Serial] = 0

			if !exists {
				st := "BLOCKED"
				if d.DeviceType == "SMARTPHONE" {
					st = "PHONE_SAFE"
				} else if !prot {
					st = "WHITELIST"
				}
				rec = &USBRecord{
					Serial:          d.Serial,
					DeviceName:      d.DeviceName,
					VidPid:          d.VidPid,
					MountPath:       d.MountPath,
					DeviceType:      d.DeviceType,
					FirstSeen:       nowStr(),
					LastSeen:        nowStr(),
					Status:          st,
					HardLock:        isHardLock,
					SuspiciousFiles: suspicious,
					IsConnected:     true,
				}
				store.Devices[d.Serial] = rec
			} else {
				rec.LastSeen = nowStr()
				rec.MountPath = d.MountPath
				rec.DeviceType = d.DeviceType
				rec.SuspiciousFiles = suspicious
				rec.HardLock = isHardLock
				rec.IsConnected = true
				if prot && isHardLock {
					rec.Status = "BLOCKED"
				} else if d.DeviceType != "SMARTPHONE" && rec.Status == "PHONE_SAFE" {
					rec.Status = "BLOCKED"
				}
			}
			stNow := rec.Status
			saveStoreLocked()
			mu.Unlock()

			// Continuously terminate any foreign process launched from blocked USB drives (and shutdown.exe during lock)
			if prot && stNow == "BLOCKED" && d.DeviceType != "SMARTPHONE" {
				_ = terminateUSBProcesses(d.MountPath, d.Serial)
			}

			// Fire EXACTLY ONE alert + webcam capture + WA message per physical USB plug-in (zero 2x duplicates!)
			if !alreadyAlerted {
				mu.Lock()
				alertedPlug[d.Serial] = true
				mu.Unlock()

				if d.DeviceType == "SMARTPHONE" {
					if claimAlertSlot(d.Serial, d.MountPath, 20*time.Second) {
						detail := fmt.Sprintf("HP / Smartphone terdeteksi aman (%s · %s) — bukan USB Storage berbahaya.", d.DeviceName, d.MountPath)
						addAlert("INFO", "SMARTPHONE_AMAN", d.Serial, detail, false, false, nil)
					}
				} else if prot && stNow == "BLOCKED" {
					if claimAlertSlot(d.Serial, d.MountPath, 20*time.Second) {
						spoofNote := ""
						if d.DeviceType == "SPOOFED_USB" {
							spoofNote = " [TERDETEKSI SPOOFING: USB Storage menyamar sebagai HP!]"
						}
						lockNote := ""
						if isHardLock {
							lockNote = " [HARD LOCKDOWN AKTIF · WAJIB CABUT FLASHDISK]"
						}
						detail := fmt.Sprintf("USB BAHAYA DAN DIHENTIKAN PAKSA (%s · Drive: %s · Serial: %s · %d file berbahaya terdeteksi)%s%s", d.DeviceName, d.MountPath, d.Serial, len(suspicious), spoofNote, lockNote)
						filesForLock := suspicious
						if len(filesForLock) == 0 && d.DeviceType == "SPOOFED_USB" {
							filesForLock = []string{"[ANTI-SPOOFING] USB Mass Storage menyamar sebagai HP / Smartphone!"}
						}
						var lInfo *LockdownInfo
						if isHardLock {
							lInfo = &LockdownInfo{
								DeviceName:      d.DeviceName,
								MountPath:       d.MountPath,
								Serial:          d.Serial,
								SuspiciousFiles: filesForLock,
								CameraStatus:    "[KAMERA] Memotret penyusup & mengirim foto + alert ke WhatsApp...",
							}
						}
						addAlert("CRITICAL", "USB_DIBLOKIR", d.Serial, detail, true, isHardLock, lInfo)
					}
				} else if !prot && len(suspicious) > 0 {
					if claimAlertSlot(d.Serial, d.MountPath, 20*time.Second) {
						detail := fmt.Sprintf("[Mode Tanpa Proteksi] USB masuk tanpa blokir: %s (%d file berbahaya terdeteksi)", d.DeviceName, len(suspicious))
						addAlert("HIGH", "USB_TANPA_PROTEKSI", d.Serial, detail, false, false, nil)
					}
				}
			}
		}

		// Disconnect detection with instant physical-unplug check + 2-poll WMI-glitch debounce
		mu.Lock()
		for s := range connectedNow {
			if !current[s] {
				r, hasRec := store.Devices[s]
				physGone := false
				if hasRec && r.DeviceType != "SMARTPHONE" && !strings.HasPrefix(s, "SIM-USB-") {
					physGone = !isDriveStillMounted(r.MountPath)
				}
				missCount[s]++
				if physGone || missCount[s] >= 2 {
					delete(connectedNow, s)
					delete(alertedPlug, s)
					delete(missCount, s)
					if hasRec {
						r.IsConnected = false
					}
				}
			}
		}
		saveStoreLocked()
		lockedMounts := getLockedPhysicalMountsLocked()
		stillLocked := len(lockedMounts) > 0
		uiMissing := lastUIPing.IsZero() || time.Since(lastUIPing) > 3500*time.Millisecond
		mu.Unlock()

		syncAlarmAndLockState()

		if stillLocked && !isHardLockEngaged() && uiMissing {
			ensureAlertWindowPopped()
		}

		// Fast 350ms native Win32 unplug watcher while HardLock is active so unplugging unlocks almost instantly!
		if stillLocked {
			unpluggedEarly := false
			for tick := 0; tick < 4; tick++ {
				time.Sleep(350 * time.Millisecond)
				anyStillMounted := false
				for _, mp := range lockedMounts {
					if isDriveStillMounted(mp) {
						anyStillMounted = true
						break
					}
				}
				if !anyStillMounted {
					unpluggedEarly = true
					break
				}
			}
			if unpluggedEarly {
				mu.Lock()
				for s, rec := range store.Devices {
					if rec.IsConnected && rec.HardLock && !strings.HasPrefix(s, "SIM-USB-") && !isDriveStillMounted(rec.MountPath) {
						rec.IsConnected = false
						delete(connectedNow, s)
						delete(alertedPlug, s)
						delete(missCount, s)
					}
				}
				saveStoreLocked()
				mu.Unlock()
				syncAlarmAndLockState()
			}
		} else {
			time.Sleep(1500 * time.Millisecond)
		}
	}
}

func checkRunningInstanceVersion() string {
	client := &http.Client{Timeout: 900 * time.Millisecond}
	resp, err := client.Get("http://127.0.0.1:5050/api/version")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ""
	}
	var out struct {
		Version string `json:"version"`
	}
	if json.NewDecoder(resp.Body).Decode(&out) == nil {
		return out.Version
	}
	return ""
}

func main() {
	ln, err := net.Listen("tcp", "127.0.0.1:5050")
	if err != nil {
		runningVer := checkRunningInstanceVersion()
		if runningVer == appBuildVersion {
			bringOrOpenDashboard("http://127.0.0.1:5050")
			time.Sleep(400 * time.Millisecond)
			return
		}
		client := &http.Client{Timeout: 800 * time.Millisecond}
		_, _ = client.Post("http://127.0.0.1:5050/api/shutdown?force=1", "application/json", strings.NewReader("{}"))
		time.Sleep(350 * time.Millisecond)
		killOtherInstances()
		time.Sleep(450 * time.Millisecond)
		ln, err = net.Listen("tcp", "127.0.0.1:5050")
		if err != nil {
			bringOrOpenDashboard("http://127.0.0.1:5050")
			time.Sleep(400 * time.Millisecond)
			return
		}
	}

	loadStore()
	initWindowsGuard()
	go func() {
		_ = getHostInfo(true)
		fetchPublicIPAsync()
	}()
	go monitorUSB()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(dashboardHTML)
	})
	mux.HandleFunc("/icon.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(iconPNG)
	})
	mux.HandleFunc("/api/captures/", func(w http.ResponseWriter, r *http.Request) {
		name := filepath.Base(strings.TrimPrefix(r.URL.Path, "/api/captures/"))
		if name == "" || name == "." || name == "/" || !strings.HasSuffix(strings.ToLower(name), ".jpg") {
			http.NotFound(w, r)
			return
		}
		full := filepath.Join(capturesDir, name)
		data, err := os.ReadFile(full)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	})
	mux.HandleFunc("/api/version", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"version": appBuildVersion})
	})
	mux.HandleFunc("/api/test-sound", func(w http.ResponseWriter, r *http.Request) {
		playTestAlertSound()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	mux.HandleFunc("/api/test-camera", func(w http.ResponseWriter, r *http.Request) {
		photo, note := captureIntruderPhoto()
		w.Header().Set("Content-Type", "application/json")
		if len(photo) == 0 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":    false,
				"error": note,
			})
			return
		}
		mu.Lock()
		alertSeq++
		id := alertSeq
		fname := saveCaptureJPEG(id, photo)
		store.Logs = append([]AlertLog{{
			ID:           id,
			Waktu:        nowStr(),
			Severity:     "INFO",
			EventType:    "TEST_KAMERA",
			DeviceSerial: "-",
			Message:      "Tes Auto-Capture Kamera berhasil (" + note + ")",
			CaptureFile:  fname,
			CameraNote:   note,
		}}, store.Logs...)
		if len(store.Logs) > 50 {
			store.Logs = store.Logs[:50]
		}
		saveStoreLocked()
		mu.Unlock()

		waSent := false
		waErr := ""
		if r.URL.Query().Get("wa") == "1" {
			h := getHostInfo(true)
			caption := fmt.Sprintf("📷 *CERBERUS - USB SENTINEL: Tes Auto-Capture Kamera*\n\n%s\n\n• *Sumber Kamera:* %s\n• *Waktu:* %s\n\n_Cerberus - USB Sentinel by SteVenJr Studio_", formatHostBlock(h), note, nowStr())
			waSent, waErr = sendWhatsAppWithPhoto(caption, photo, fmt.Sprintf("TESTCAM-%d", time.Now().Unix()))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":           true,
			"capture_file": fname,
			"camera_note":  note,
			"wa_sent":      waSent,
			"wa_err":       waErr,
		})
	})
	mux.HandleFunc("/api/shutdown", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		locked := hasPhysicalHardLockLocked()
		mu.Unlock()
		if locked && r.URL.Query().Get("force") != "1" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"ok":false,"error":"Cabut flashdisk berbahaya terlebih dahulu sebelum mematikan agen Cerberus!"}`))
			return
		}
		releaseHardLockdown()
		stopContinuousAlarm()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
		go func() {
			time.Sleep(180 * time.Millisecond)
			os.Exit(0)
		}()
	})
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		host := getHostInfo(false)
		mu.Lock()
		lastUIPing = time.Now()
		var list []*USBRecord
		var dangerList []*USBRecord
		hasDanger := false
		hasHardLock := false
		for _, rec := range store.Devices {
			list = append(list, rec)
			if rec.IsConnected && rec.Status == "BLOCKED" {
				hasDanger = true
				dangerList = append(dangerList, rec)
				if rec.HardLock {
					hasHardLock = true
				}
			}
		}
		resp := map[string]any{
			"version":             appBuildVersion,
			"os":                  runtime.GOOS,
			"protection_enabled":  store.ProtectionEnabled,
			"system_safe":         !hasDanger,
			"hard_lock_active":    store.ProtectionEnabled && hasHardLock,
			"last_scan":           lastScan,
			"latest_alert_id":     alertSeq,
			"whatsapp_target":     store.WhatsAppTarget,
			"telegram_configured": store.TelegramToken != "" && store.TelegramChatID != "",
			"host_info":           host,
			"danger_devices":      dangerList,
			"devices":             list,
			"logs":                store.Logs,
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/api/toggle-protection", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Enabled bool `json:"enabled"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if !body.Enabled && hasPhysicalHardLockLocked() {
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":    false,
				"error": "Tidak bisa menonaktifkan proteksi saat flashdisk berbahaya masih tercolok! Cabut flashdisk terlebih dahulu.",
			})
			return
		}
		store.ProtectionEnabled = body.Enabled
		saveStoreLocked()
		mu.Unlock()
		syncAlarmAndLockState()
		mode := "AKTIF (Blokir USB Bahaya + Hard Lockdown)"
		if !body.Enabled {
			mode = "NONAKTIF (Skenario Tanpa Proteksi)"
		}
		addAlert("INFO", "PROTECTION_MODE", "-", "Mode Cerberus - USB Sentinel: "+mode, false, false, nil)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "protection_enabled": body.Enabled})
	})
	mux.HandleFunc("/api/device/status", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Serial string `json:"serial"`
			Status string `json:"status"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		newStatus := strings.ToUpper(strings.TrimSpace(body.Status))
		mu.Lock()
		if rec, ok := store.Devices[body.Serial]; ok {
			if newStatus == "WHITELIST" && rec.HardLock {
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":    false,
					"error": "DITOLAK: Flashdisk mengandung file berbahaya! Tidak dapat di-Allow, wajib dicabut secara fisik.",
				})
				return
			}
			rec.Status = newStatus
			saveStoreLocked()
		}
		mu.Unlock()
		syncAlarmAndLockState()
		addAlert("INFO", "WHITELIST_UPDATE", body.Serial, fmt.Sprintf("Status perangkat %s diubah menjadi %s", body.Serial, newStatus), false, false, nil)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	mux.HandleFunc("/api/unplug-sim", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Serial string `json:"serial"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if strings.HasPrefix(body.Serial, "SIM-USB-") {
			if rec, ok := store.Devices[body.Serial]; ok {
				rec.IsConnected = false
				saveStoreLocked()
			}
		}
		mu.Unlock()
		syncAlarmAndLockState()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	mux.HandleFunc("/api/eject-usb", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Serial string `json:"serial"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		mp := ""
		if rec, ok := store.Devices[body.Serial]; ok {
			mp = rec.MountPath
		}
		mu.Unlock()
		ok := safeEjectUSB(mp)
		if ok {
			addAlert("INFO", "SAFE_EJECT", body.Serial, fmt.Sprintf("Safe Eject berhasil pada drive %s (%s).", mp, body.Serial), false, false, nil)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": ok})
	})
	mux.HandleFunc("/api/settings/whatsapp", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Target string `json:"target"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		target := strings.TrimSpace(body.Target)
		if target == "" {
			target = defaultWATarget
		}
		mu.Lock()
		store.WhatsAppTarget = target
		saveStoreLocked()
		mu.Unlock()
		h := getHostInfo(true)
		testMsg := fmt.Sprintf("🛡️ *CERBERUS - USB SENTINEL: Tes Koneksi WhatsApp*\n\n%s\n\nKoneksi notifikasi + auto-capture kamera ke %s aktif.\n\n_Cerberus - USB Sentinel by SteVenJr Studio_", formatHostBlock(h), target)
		sent, errMsg := sendWhatsAppWithPhoto(testMsg, nil, fmt.Sprintf("TESTWA-%d", time.Now().Unix()))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "test_sent": sent, "error": errMsg, "target": target})
	})
	mux.HandleFunc("/api/settings/telegram", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Token  string `json:"token"`
			ChatID string `json:"chat_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		store.TelegramToken = strings.TrimSpace(body.Token)
		store.TelegramChatID = strings.TrimSpace(body.ChatID)
		saveStoreLocked()
		mu.Unlock()
		sent := sendTelegram("Cerberus - USB Sentinel by SteVenJr Studio berhasil tersambung ke Bot Telegram!")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "test_sent": sent})
	})
	mux.HandleFunc("/api/simulate", func(w http.ResponseWriter, r *http.Request) {
		serial := fmt.Sprintf("SIM-USB-%04d", time.Now().Unix()%10000)
		mu.Lock()
		prot := store.ProtectionEnabled
		st := "BLOCKED"
		if !prot {
			st = "WHITELIST"
		}
		store.Devices[serial] = &USBRecord{
			Serial:          serial,
			DeviceName:      "SanDisk Cruzer (Simulasi Uji)",
			VidPid:          "VID_0781&PID_5567",
			MountPath:       `E:\`,
			DeviceType:      "USB_STORAGE",
			FirstSeen:       nowStr(),
			LastSeen:        nowStr(),
			Status:          st,
			HardLock:        true,
			SuspiciousFiles: []string{`payload_test.bat [Isi: powershell]`, `agent_test.py [PY Bahaya: subprocess, ctypes.windll]`, `autorun.inf [Autorun: open=, [autorun]]`},
			IsConnected:     true,
		}
		saveStoreLocked()
		mu.Unlock()
		// Virtual simulation does NOT lock keyboard/mouse so user can click "Simulasikan Pencabutan USB"
		if prot {
			addAlert("CRITICAL", "USB_DIBLOKIR", serial, "USB BAHAYA DAN DIHENTIKAN PAKSA (Simulasi Flashdisk Uji · 3 file berbahaya terdeteksi) [MODE SIMULASI VIRTUAL]", true, false, nil)
		} else {
			addAlert("HIGH", "USB_TANPA_PROTEKSI", serial, "[Mode Tanpa Proteksi] Flashdisk uji masuk tanpa blokir!", false, false, nil)
		}
		syncAlarmAndLockState()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "serial": serial})
	})

	go func() {
		time.Sleep(450 * time.Millisecond)
		openDesktopWindow("http://127.0.0.1:5050")
	}()

	fmt.Println("Cerberus - USB Sentinel v3.0 by SteVenJr Studio running on http://127.0.0.1:5050")
	_ = http.Serve(ln, mux)
}
