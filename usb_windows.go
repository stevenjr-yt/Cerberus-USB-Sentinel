//go:build windows

package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32                = syscall.NewLazyDLL("kernel32.dll")
	user32                  = syscall.NewLazyDLL("user32.dll")
	winmm                   = syscall.NewLazyDLL("winmm.dll")
	procGetLogicalDriveStrW = kernel32.NewProc("GetLogicalDriveStringsW")
	procGetDriveTypeW       = kernel32.NewProc("GetDriveTypeW")
	procGetVolumeInfoW      = kernel32.NewProc("GetVolumeInformationW")
	procBeep                = kernel32.NewProc("Beep")
	procMessageBoxW         = user32.NewProc("MessageBoxW")
	procKeybdEvent          = user32.NewProc("keybd_event")
	procEnumWindows         = user32.NewProc("EnumWindows")
	procGetWindowTextW      = user32.NewProc("GetWindowTextW")
	procIsWindowVisible     = user32.NewProc("IsWindowVisible")
	procShowWindow          = user32.NewProc("ShowWindow")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procPlaySoundW          = winmm.NewProc("PlaySoundW")
	procWaveOutSetVolume    = winmm.NewProc("waveOutSetVolume")

	alarmMu      sync.Mutex
	alarmPlaying bool
	alarmWavPath string
	psAudioCmd   *exec.Cmd

	enumWinOnce  sync.Once
	enumWinCb    uintptr
	enumWinMu    sync.Mutex
	enumFoundWnd uintptr
)

const (
	driveRemovable      = 2
	vkVolumeUp          = 0xAF
	keyEventExtendedKey = 0x0001
	keyEventKeyUp       = 0x0002
	sndAsync            = 0x0001
	sndNoDefault        = 0x0002
	sndMemory           = 0x0004
	sndLoop             = 0x0008
	sndFilename         = 0x00020000
	sndPurge            = 0x0040
)

// Fast native Win32 check (< 1ms, zero PowerShell) to detect physical flashdisk removal instantly.
func isDriveStillMounted(mountPath string) bool {
	if len(mountPath) < 2 || mountPath == "-" || strings.HasPrefix(mountPath, "HP /") {
		return false
	}
	root := strings.ToUpper(mountPath[:2]) + `\`
	dPtr, err := syscall.UTF16PtrFromString(root)
	if err != nil {
		return false
	}
	volName := make([]uint16, 256)
	var volSerial uint32
	okVol, _, _ := procGetVolumeInfoW.Call(
		uintptr(unsafe.Pointer(dPtr)),
		uintptr(unsafe.Pointer(&volName[0])),
		uintptr(len(volName)),
		uintptr(unsafe.Pointer(&volSerial)),
		0, 0, 0, 0,
	)
	return okVol != 0
}

// Exact Stuxnet klaxon alert WAV: 2.0s smooth cosine sweep 520 Hz <-> 1180 Hz at 44.1 kHz 16-bit PCM.
func ensureStuxnetAlertWAV() string {
	wavPath := filepath.Join(os.TempDir(), "cerberus_klaxon_alert.wav")
	if fi, err := os.Stat(wavPath); err == nil && fi.Size() > 100000 {
		return wavPath
	}
	const (
		sampleRate = 44100
		duration   = 2.0
		numSamples = int(sampleRate * duration)
		dataSize   = numSamples * 2
	)
	buf := make([]byte, 44+dataSize)
	copy(buf[0:4], "RIFF")
	binary.LittleEndian.PutUint32(buf[4:8], uint32(36+dataSize))
	copy(buf[8:12], "WAVE")
	copy(buf[12:16], "fmt ")
	binary.LittleEndian.PutUint32(buf[16:20], 16)
	binary.LittleEndian.PutUint16(buf[20:22], 1)
	binary.LittleEndian.PutUint16(buf[22:24], 1)
	binary.LittleEndian.PutUint32(buf[24:28], sampleRate)
	binary.LittleEndian.PutUint32(buf[28:32], sampleRate*2)
	binary.LittleEndian.PutUint16(buf[32:34], 2)
	binary.LittleEndian.PutUint16(buf[34:36], 16)
	copy(buf[36:40], "data")
	binary.LittleEndian.PutUint32(buf[40:44], uint32(dataSize))

	phase := 0.0
	for i := 0; i < numSamples; i++ {
		t := float64(i) / float64(sampleRate)
		sweep := 0.5 - 0.5*math.Cos(2.0*math.Pi*(t/duration))
		freq := 520.0 + 660.0*sweep
		phase += 2.0 * math.Pi * freq / float64(sampleRate)
		raw := 0.60*math.Sin(phase) + 0.25*math.Sin(2.0*phase) + 0.15*math.Sin(3.0*phase)
		v := int(raw * 31000.0)
		if v > 32767 {
			v = 32767
		} else if v < -32767 {
			v = -32767
		}
		binary.LittleEndian.PutUint16(buf[44+i*2:46+i*2], uint16(int16(v)))
	}
	_ = os.WriteFile(wavPath, buf, 0644)
	return wavPath
}

// Fast native Win32 bump (zero PowerShell spawn) used every 250ms to prevent lowering/muting volume.
func fastVolumeBump(steps int) {
	procWaveOutSetVolume.Call(0, 0xFFFFFFFF)
	for i := 0; i < steps; i++ {
		procKeybdEvent.Call(vkVolumeUp, 0, keyEventExtendedKey, 0)
		procKeybdEvent.Call(vkVolumeUp, 0, keyEventExtendedKey|keyEventKeyUp, 0)
	}
}

// Triple-layer guaranteed unmute & volume 100% on Windows 10/11 (WinMM + Win32 EXTENDEDKEY + Wscript.Shell).
func boostSystemVolumeMax() {
	fastVolumeBump(55)
	cmd := exec.Command("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command",
		`$ws = New-Object -ComObject Wscript.Shell; 1..55 | ForEach-Object { $ws.SendKeys([char]175) }`)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
}

func startContinuousAlarm() {
	alarmMu.Lock()
	if alarmPlaying {
		alarmMu.Unlock()
		return
	}
	alarmPlaying = true
	if alarmWavPath == "" {
		alarmWavPath = ensureStuxnetAlertWAV()
	}
	wavPath := alarmWavPath
	alarmMu.Unlock()

	fastVolumeBump(55)
	go boostSystemVolumeMax()

	pUTF16, err := syscall.UTF16PtrFromString(wavPath)
	played := false
	if err == nil {
		ret, _, _ := procPlaySoundW.Call(
			uintptr(unsafe.Pointer(pUTF16)),
			0,
			uintptr(sndFilename|sndAsync|sndLoop),
		)
		played = ret != 0
	}
	if !played {
		safePath := strings.ReplaceAll(wavPath, "'", "''")
		psCmd := fmt.Sprintf("$p = New-Object System.Media.SoundPlayer('%s'); $p.PlayLooping(); while ($true) { Start-Sleep -Seconds 1 }", safePath)
		cmd := exec.Command("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", psCmd)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if cmd.Start() == nil {
			alarmMu.Lock()
			psAudioCmd = cmd
			alarmMu.Unlock()
		}
	}

	// Aggressive 250ms volume lock: snaps volume back to 100% if anything attempts to lower or mute it
	go func() {
		ticks := 0
		for {
			time.Sleep(250 * time.Millisecond)
			alarmMu.Lock()
			still := alarmPlaying
			alarmMu.Unlock()
			if !still {
				return
			}
			fastVolumeBump(12)
			ticks++
			if ticks%16 == 0 {
				go boostSystemVolumeMax()
			}
		}
	}()
}

func stopContinuousAlarm() {
	alarmMu.Lock()
	alarmPlaying = false
	cmd := psAudioCmd
	psAudioCmd = nil
	alarmMu.Unlock()

	procPlaySoundW.Call(0, 0, sndPurge)
	procPlaySoundW.Call(0, 0, 0)
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func playTestAlertSound() {
	go func() {
		wavPath := ensureStuxnetAlertWAV()
		boostSystemVolumeMax()
		if pUTF16, err := syscall.UTF16PtrFromString(wavPath); err == nil {
			procPlaySoundW.Call(uintptr(unsafe.Pointer(pUTF16)), 0, uintptr(sndFilename|sndAsync|sndLoop))
			time.Sleep(3200 * time.Millisecond)
			alarmMu.Lock()
			stillDanger := alarmPlaying
			alarmMu.Unlock()
			if !stillDanger {
				procPlaySoundW.Call(0, 0, sndPurge)
			}
		}
	}()
}

func showNativePopup(title, message string) {
	go func() {
		tPtr, _ := syscall.UTF16PtrFromString(title)
		mPtr, _ := syscall.UTF16PtrFromString(message)
		procMessageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), 0x00051010)
	}()
}

func killOtherInstances() {
	myPID := os.Getpid()
	ps := fmt.Sprintf(`Get-CimInstance Win32_Process | Where-Object { ($_.Name -eq 'Cerberus.exe' -or $_.Name -eq 'DCSC_EDR.exe') -and $_.ProcessId -ne %d } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`, myPID)
	_ = runHiddenPowerShell(ps)
}

func openDesktopWindow(url string) {
	browsers := []string{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
	}
	for _, b := range browsers {
		if _, err := os.Stat(b); err != nil {
			continue
		}
		cmd := exec.Command(b, "--new-window", "--app="+url, "--window-size=1280,860")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if err := cmd.Start(); err == nil {
			return
		}
	}
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Start()
}

func findAndFocusDashboardWindow() bool {
	enumWinOnce.Do(func() {
		enumWinCb = syscall.NewCallback(func(hwnd uintptr, lparam uintptr) uintptr {
			vis, _, _ := procIsWindowVisible.Call(hwnd)
			if vis == 0 {
				return 1
			}
			buf := make([]uint16, 256)
			n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
			if n > 0 {
				title := syscall.UTF16ToString(buf[:n])
				if strings.Contains(title, "USB Sentinel") && !strings.Contains(title, "Lock Shield") {
					enumFoundWnd = hwnd
					return 0
				}
			}
			return 1
		})
	})
	enumWinMu.Lock()
	enumFoundWnd = 0
	procEnumWindows.Call(enumWinCb, 0)
	found := enumFoundWnd
	enumWinMu.Unlock()

	if found != 0 {
		procShowWindow.Call(found, 9) // SW_RESTORE
		procSetForegroundWindow.Call(found)
		return true
	}
	return false
}

func bringOrOpenDashboard(url string) {
	if !findAndFocusDashboardWindow() {
		openDesktopWindow(url)
	}
}

func runHiddenPowerShell(script string) string {
	cmd := exec.Command("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func safeEjectUSB(mountPath string) bool {
	if len(mountPath) < 2 || mountPath == "-" || strings.HasPrefix(mountPath, "HP /") {
		return false
	}
	drive := strings.ToUpper(mountPath[:2])
	ps := fmt.Sprintf(`$sh = New-Object -ComObject Shell.Application; $it = $sh.Namespace(17).ParseName('%s'); if ($it) { $it.InvokeVerb('Eject') }`, drive)
	_ = runHiddenPowerShell(ps)

	volPath, err := syscall.UTF16PtrFromString(`\\.\` + drive)
	if err == nil {
		h, err := syscall.CreateFile(
			volPath,
			syscall.GENERIC_READ|syscall.GENERIC_WRITE,
			syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
			nil,
			syscall.OPEN_EXISTING,
			0,
			0,
		)
		if err == nil && h != syscall.InvalidHandle {
			defer syscall.CloseHandle(h)
			var bytesRet uint32
			_ = syscall.DeviceIoControl(h, 0x00090018, nil, 0, nil, 0, &bytesRet, nil)
			_ = syscall.DeviceIoControl(h, 0x00090020, nil, 0, nil, 0, &bytesRet, nil)
			_ = syscall.DeviceIoControl(h, 0x002D4808, nil, 0, nil, 0, &bytesRet, nil)
		}
	}
	return true
}

func looksLikePhoneName(s string) bool {
	low := strings.ToLower(s)
	keywords := []string{
		"iphone", "ipad", "apple mobile", "android", "samsung", "galaxy",
		"xiaomi", "redmi", "poco", "oppo", "vivo", "realme", "huawei",
		"infinix", "tecno", "pixel", "oneplus", "mtp", "adb", "phone", "hp ",
	}
	for _, k := range keywords {
		if strings.Contains(low, k) {
			return true
		}
	}
	return false
}

func isAuxBootPartitionLabel(label string) bool {
	up := strings.ToUpper(strings.TrimSpace(label))
	return up == "VTOYEFI" || up == "EFI" || up == "ESP" || up == "SYSTEM RESERVED"
}

func detectUSBDevices() []DetectedUSB {
	var result []DetectedUSB

	// 1. Scan mounted DRIVE_REMOVABLE drive letters via kernel32.dll
	buf := make([]uint16, 256)
	n, _, _ := procGetLogicalDriveStrW.Call(uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])))
	var removableDrives []string
	if n > 0 {
		start := 0
		for i := 0; i < int(n); i++ {
			if buf[i] == 0 {
				if i > start {
					drv := syscall.UTF16ToString(buf[start:i])
					dPtr, _ := syscall.UTF16PtrFromString(drv)
					dt, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(dPtr)))
					if dt == driveRemovable && isDriveStillMounted(drv) {
						removableDrives = append(removableDrives, drv)
					}
				}
				start = i + 1
			}
		}
	}

	// 2. Query mounted USB Mass Storage disks — collect ALL partitions per physical disk so multi-partition USBs (e.g. Ventoy + VTOYEFI) NEVER trigger 2x alerts!
	type diskInfo struct {
		Name     string   `json:"Name"`
		Serial   string   `json:"Serial"`
		UniqueId string   `json:"UniqueId"`
		Drive    string   `json:"Drive"`
		Drives   []string `json:"Drives"`
	}
	psDisk := `Get-Disk | Where-Object { $_.BusType -eq 'USB' -and $_.Size -gt 0 } | ForEach-Object { $d=$_; $ps=Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter } | Sort-Object -Property Size -Descending; if ($ps) { $all=@($ps | ForEach-Object { $_.DriveLetter+':\' }); [PSCustomObject]@{ Name=$d.FriendlyName; Serial=$d.SerialNumber; UniqueId=$d.UniqueId; Drive=$all[0]; Drives=$all } } } | ConvertTo-Json -Compress`
	out := runHiddenPowerShell(psDisk)
	seenDrives := map[string]bool{}
	seenSerials := map[string]bool{}

	if out != "" {
		var disks []diskInfo
		if strings.HasPrefix(out, "{") {
			var single diskInfo
			if json.Unmarshal([]byte(out), &single) == nil {
				disks = append(disks, single)
			}
		} else {
			_ = json.Unmarshal([]byte(out), &disks)
		}
		for _, d := range disks {
			drv := strings.TrimSpace(d.Drive)
			if drv == "" || drv == "-" {
				continue
			}
			for _, ad := range d.Drives {
				if strings.TrimSpace(ad) != "" {
					seenDrives[strings.ToUpper(strings.TrimSpace(ad))] = true
				}
			}
			seenDrives[strings.ToUpper(drv)] = true

			serial := strings.ToUpper(strings.TrimSpace(d.Serial))
			if serial == "" {
				serial = strings.ToUpper(strings.TrimSpace(d.UniqueId))
			}
			if serial == "" {
				serial = "USB-WIN-" + strings.ReplaceAll(strings.ToUpper(drv), `:\`, "")
			}
			if seenSerials[serial] {
				continue
			}
			seenSerials[serial] = true

			name := strings.TrimSpace(d.Name)
			if name == "" {
				name = "USB Mass Storage"
			}
			dtype := "USB_STORAGE"
			if looksLikePhoneName(name) {
				dtype = "SPOOFED_USB"
			}
			result = append(result, DetectedUSB{
				Serial:     serial,
				DeviceName: name,
				VidPid:     "USBSTOR\\WIN32",
				MountPath:  drv,
				DeviceType: dtype,
			})
		}
	}

	// 3. Fallback for mounted removable drives not returned by Get-Disk (skipping auxiliary EFI/VTOYEFI partitions)
	for _, drv := range removableDrives {
		if seenDrives[strings.ToUpper(drv)] {
			continue
		}
		dPtr, _ := syscall.UTF16PtrFromString(drv)
		volName := make([]uint16, 256)
		var volSerial uint32
		okVol, _, _ := procGetVolumeInfoW.Call(
			uintptr(unsafe.Pointer(dPtr)),
			uintptr(unsafe.Pointer(&volName[0])),
			uintptr(len(volName)),
			uintptr(unsafe.Pointer(&volSerial)),
			0, 0, 0, 0,
		)
		if okVol == 0 {
			continue
		}
		label := strings.TrimSpace(syscall.UTF16ToString(volName))
		if isAuxBootPartitionLabel(label) {
			continue
		}
		if label == "" {
			label = "Removable USB Drive (" + drv + ")"
		}
		dtype := "USB_STORAGE"
		if looksLikePhoneName(label) {
			dtype = "SPOOFED_USB"
		}
		ser := fmt.Sprintf("VOL-%08X", volSerial)
		if seenSerials[ser] {
			continue
		}
		seenSerials[ser] = true
		result = append(result, DetectedUSB{
			Serial:     ser,
			DeviceName: label,
			VidPid:     "WIN32\\REMOVABLE",
			MountPath:  drv,
			DeviceType: dtype,
		})
	}

	// 4. Detect genuine Smartphones (MTP / WPD non-USBSTOR / Apple Mobile / Android ADB / USB Tethering)
	type phoneInfo struct {
		Name     string `json:"Name"`
		DeviceId string `json:"DeviceId"`
		Class    string `json:"Class"`
	}
	psPhone := `Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | Where-Object { $_.Present -eq $true -and $_.Status -eq 'OK' -and $_.DeviceID -match '^USB\\VID_' -and $_.DeviceID -notmatch 'USBSTOR' -and ($_.PNPClass -eq 'WPD' -or $_.PNPClass -eq 'AndroidUsbDeviceClass' -or $_.Name -match 'Apple iPhone|Apple Mobile Device|MTP|Android|ADB|Remote NDIS|USB Tethering|Samsung Mobile|Xiaomi|Redmi|POCO|OPPO|Vivo|Realme|Huawei|Infinix|Tecno|Pixel') } | Select-Object -First 4 @{N='Name';E={$_.Name}},@{N='DeviceId';E={$_.DeviceID}},@{N='Class';E={$_.PNPClass}} | ConvertTo-Json -Compress`
	pOut := runHiddenPowerShell(psPhone)
	if pOut != "" {
		var phones []phoneInfo
		if strings.HasPrefix(pOut, "{") {
			var single phoneInfo
			if json.Unmarshal([]byte(pOut), &single) == nil {
				phones = append(phones, single)
			}
		} else {
			_ = json.Unmarshal([]byte(pOut), &phones)
		}
		seenPhones := map[string]bool{}
		for _, ph := range phones {
			id := strings.TrimSpace(ph.DeviceId)
			if id == "" {
				continue
			}
			parts := strings.Split(id, `\`)
			ser := "PHONE-" + strings.ToUpper(parts[len(parts)-1])
			vidpid := "USB\\PHONE"
			if len(parts) >= 2 {
				vidpid = parts[1]
			}
			if seenPhones[ser] {
				continue
			}
			seenPhones[ser] = true
			name := strings.TrimSpace(ph.Name)
			if name == "" {
				name = "Smartphone (MTP/Tethering)"
			}
			result = append(result, DetectedUSB{
				Serial:     ser,
				DeviceName: name,
				VidPid:     vidpid,
				MountPath:  "HP / " + ph.Class,
				DeviceType: "SMARTPHONE",
			})
		}
	}

	return result
}

func terminateUSBProcesses(mountPath, serial string) int {
	if len(mountPath) < 2 || mountPath == "-" {
		return 0
	}
	drive := strings.ToUpper(mountPath[:2])
	myPID := os.Getpid()
	ps := fmt.Sprintf(`Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and $_.ProcessId -ne %d -and ($_.ExecutablePath -like '%s*' -or $_.CommandLine -like '*%s*' -or $_.Name -eq 'shutdown.exe') } | Select-Object ProcessId,Name | ConvertTo-Json -Compress`, myPID, drive, drive)
	out := runHiddenPowerShell(ps)
	if out == "" {
		return 0
	}
	type procItem struct {
		ProcessId int    `json:"ProcessId"`
		Name      string `json:"Name"`
	}
	var procs []procItem
	if strings.HasPrefix(out, "{") {
		var p procItem
		if json.Unmarshal([]byte(out), &p) == nil {
			procs = append(procs, p)
		}
	} else {
		_ = json.Unmarshal([]byte(out), &procs)
	}
	killed := 0
	for _, p := range procs {
		name := strings.ToLower(strings.TrimSpace(p.Name))
		if p.ProcessId <= 4 || p.ProcessId == myPID || name == "cerberus.exe" || name == "dcsc_edr.exe" || name == "explorer.exe" || name == "svchost.exe" || name == "system" {
			continue
		}
		killCmd := exec.Command("taskkill", "/F", "/PID", fmt.Sprintf("%d", p.ProcessId))
		killCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = killCmd.Run()
		killed++
	}
	return killed
}

func collectPlatformHostInfo() HostInfo {
	info := HostInfo{
		Model:       "Windows PC / Laptop",
		OSName:      "Microsoft Windows (64-bit)",
		CPU:         "-",
		RAMSummary:  "-",
		NetworkName: "-",
	}
	ps := `
$cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
$ssid = ''
try {
  $wl = (netsh wlan show interfaces 2>$null | Select-String '^\s*SSID\s*:' | Select-Object -First 1)
  if ($wl) { $ssid = ($wl.Line -split ':',2)[1].Trim() }
} catch {}
$netProf = ''
try {
  $np = Get-NetConnectionProfile -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($np) { $netProf = $np.Name }
} catch {}
$netName = if ($ssid) { $ssid } elseif ($netProf) { $netProf } else { 'Offline / Lokal' }
[PSCustomObject]@{
  Manufacturer = if ($cs) { $cs.Manufacturer } else { '' }
  Model        = if ($cs) { $cs.Model } else { '' }
  OSCaption    = if ($os) { $os.Caption } else { 'Microsoft Windows' }
  OSArch       = if ($os) { $os.OSArchitecture } else { '64-bit' }
  TotalKB      = if ($os) { [int64]$os.TotalVisibleMemorySize } else { 0 }
  FreeKB       = if ($os) { [int64]$os.FreePhysicalMemory } else { 0 }
  CPU          = if ($cpu) { $cpu.Name } else { '' }
  NetworkName  = $netName
} | ConvertTo-Json -Compress`

	out := runHiddenPowerShell(ps)
	if out == "" {
		return info
	}
	var raw struct {
		Manufacturer string `json:"Manufacturer"`
		Model        string `json:"Model"`
		OSCaption    string `json:"OSCaption"`
		OSArch       string `json:"OSArch"`
		TotalKB      int64  `json:"TotalKB"`
		FreeKB       int64  `json:"FreeKB"`
		CPU          string `json:"CPU"`
		NetworkName  string `json:"NetworkName"`
	}
	if json.Unmarshal([]byte(out), &raw) == nil {
		mfr := strings.TrimSpace(raw.Manufacturer)
		mod := strings.TrimSpace(raw.Model)
		combined := strings.TrimSpace(mfr + " " + mod)
		if strings.HasPrefix(strings.ToLower(mod), strings.ToLower(mfr)) && mfr != "" {
			combined = mod
		}
		if combined != "" {
			info.Model = combined
		}
		if strings.TrimSpace(raw.OSCaption) != "" {
			arch := strings.TrimSpace(raw.OSArch)
			if arch != "" {
				info.OSName = fmt.Sprintf("%s (%s)", strings.TrimSpace(raw.OSCaption), arch)
			} else {
				info.OSName = strings.TrimSpace(raw.OSCaption)
			}
		}
		if strings.TrimSpace(raw.CPU) != "" {
			info.CPU = strings.Join(strings.Fields(raw.CPU), " ")
		}
		if raw.TotalKB > 0 {
			totalGB := float64(raw.TotalKB) / (1024.0 * 1024.0)
			freeGB := float64(raw.FreeKB) / (1024.0 * 1024.0)
			usedGB := totalGB - freeGB
			if usedGB < 0 {
				usedGB = 0
			}
			info.RAMSummary = fmt.Sprintf("%.1f GB (Terpakai %.1f GB · Sisa %.1f GB)", totalGB, usedGB, freeGB)
		}
		if strings.TrimSpace(raw.NetworkName) != "" {
			info.NetworkName = strings.TrimSpace(raw.NetworkName)
		}
	}
	return info
}
