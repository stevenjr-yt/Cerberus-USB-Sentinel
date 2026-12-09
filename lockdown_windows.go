//go:build windows

package main

import (
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

var (
	gdi32 = syscall.NewLazyDLL("gdi32.dll")

	procGetModuleHandleW            = kernel32.NewProc("GetModuleHandleW")
	procSetProcessShutdownParams    = kernel32.NewProc("SetProcessShutdownParameters")
	procSetThreadExecutionState     = kernel32.NewProc("SetThreadExecutionState")
	procRegisterClassExW            = user32.NewProc("RegisterClassExW")
	procCreateWindowExW             = user32.NewProc("CreateWindowExW")
	procDefWindowProcW              = user32.NewProc("DefWindowProcW")
	procGetMessageW                 = user32.NewProc("GetMessageW")
	procTranslateMessage            = user32.NewProc("TranslateMessage")
	procDispatchMessageW            = user32.NewProc("DispatchMessageW")
	procPostMessageW                = user32.NewProc("PostMessageW")
	procSetWindowPos                = user32.NewProc("SetWindowPos")
	procBringWindowToTop            = user32.NewProc("BringWindowToTop")
	procGetSystemMetrics            = user32.NewProc("GetSystemMetrics")
	procSetWindowsHookExW           = user32.NewProc("SetWindowsHookExW")
	procUnhookWindowsHookEx         = user32.NewProc("UnhookWindowsHookEx")
	procCallNextHookEx              = user32.NewProc("CallNextHookEx")
	procClipCursor                  = user32.NewProc("ClipCursor")
	procSetCursorPos                = user32.NewProc("SetCursorPos")
	procSetTimer                    = user32.NewProc("SetTimer")
	procKillTimer                   = user32.NewProc("KillTimer")
	procInvalidateRect              = user32.NewProc("InvalidateRect")
	procBeginPaint                  = user32.NewProc("BeginPaint")
	procEndPaint                    = user32.NewProc("EndPaint")
	procFillRect                    = user32.NewProc("FillRect")
	procDrawTextW                   = user32.NewProc("DrawTextW")
	procShutdownBlockReasonCreate   = user32.NewProc("ShutdownBlockReasonCreate")
	procShutdownBlockReasonDestroy  = user32.NewProc("ShutdownBlockReasonDestroy")
	procGetClientRect               = user32.NewProc("GetClientRect")
	procCreateSolidBrush            = gdi32.NewProc("CreateSolidBrush")
	procCreatePen                   = gdi32.NewProc("CreatePen")
	procCreateFontW                 = gdi32.NewProc("CreateFontW")
	procSelectObject                = gdi32.NewProc("SelectObject")
	procDeleteObject                = gdi32.NewProc("DeleteObject")
	procSetTextColor                = gdi32.NewProc("SetTextColor")
	procSetBkMode                   = gdi32.NewProc("SetBkMode")
	procRoundRect                   = gdi32.NewProc("RoundRect")
	procCreateCompatibleDC          = gdi32.NewProc("CreateCompatibleDC")
	procCreateCompatibleBitmap      = gdi32.NewProc("CreateCompatibleBitmap")
	procBitBlt                      = gdi32.NewProc("BitBlt")
	procDeleteDC                    = gdi32.NewProc("DeleteDC")
)

const (
	wmClose           = 0x0010
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
	wmPaint           = 0x000F
	wmEraseBkgnd      = 0x0014
	wmSysCommand      = 0x0112
	wmTimer           = 0x0113
	wmAppEngageLock   = 0x8001
	wmAppReleaseLock  = 0x8002
	wmAppRefreshPaint = 0x8003

	wsPopup        = 0x80000000
	wsExTopmost    = 0x00000008
	wsExToolWindow = 0x00000080

	swHide       = 0
	swShow       = 5
	swpShowWin   = 0x0040
	hwndTopmost  = ^uintptr(0) // (HWND)-1
	whKeyboardLL = 13
	whMouseLL    = 14
	llkhfInject  = 0x00000010

	smCxScreen        = 0
	smCyScreen        = 1
	smXVirtualScreen  = 76
	smYVirtualScreen  = 77
	smCxVirtualScreen = 78
	smCyVirtualScreen = 79

	dtCenter      = 0x00000001
	dtVCenter     = 0x00000004
	dtWordBreak   = 0x00000010
	dtSingleLine  = 0x00000020
	dtLeft        = 0x00000000
	dtNoPrefix    = 0x00000800
	transparentBk = 1
	srcCopy       = 0x00CC0020

	esContinuous      = 0x80000000
	esSystemRequired  = 0x00000001
	esDisplayRequired = 0x00000002

	lockTimerID = 101
)

type winPoint struct {
	X int32
	Y int32
}

type winRect struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

type winMsg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
	_       uint32
}

type winPaintStruct struct {
	Hdc        uintptr
	FErase     int32
	RcPaint    winRect
	FRestore   int32
	FIncUpdate int32
	RgbRes     [32]byte
	_          [4]byte
}

type winWndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type kbdLLHookStruct struct {
	VkCode      uint32
	ScanCode    uint32
	Flags       uint32
	Time        uint32
	DwExtraInfo uintptr
}

var (
	guardInitOnce  sync.Once
	lockHwnd       uintptr
	lockHwndReady  = make(chan struct{})
	hardLockFlag   atomic.Bool
	kbdHookHandle  uintptr
	mouseHookHdl   uintptr
	lockPulseTick  int32
	lockInfoMu     sync.Mutex
	lockInfoState  LockdownInfo
	wndProcCb      uintptr
	kbdHookCb      uintptr
	mouseHookCb    uintptr
)

func rgbColor(r, g, b byte) uintptr {
	return uintptr(r) | uintptr(g)<<8 | uintptr(b)<<16
}

func abortPendingShutdown() {
	cmd := exec.Command("shutdown", "/a")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Start()
}

func lowLevelKeyboardProc(nCode int32, wParam, lParam uintptr) uintptr {
	if nCode >= 0 && hardLockFlag.Load() {
		if lParam != 0 {
			kb := (*kbdLLHookStruct)(unsafe.Pointer(lParam))
			// Allow ONLY Cerberus's own injected VK_VOLUME_UP so 100% volume lock keeps working
			if kb.VkCode == vkVolumeUp && (kb.Flags&llkhfInject) != 0 {
				ret, _, _ := procCallNextHookEx.Call(kbdHookHandle, uintptr(nCode), wParam, lParam)
				return ret
			}
		}
		// Swallow EVERY physical keystroke (Alt+Tab, Alt+F4, Win, Ctrl+Esc, Vol Down, Mute, Esc, etc.)
		return 1
	}
	ret, _, _ := procCallNextHookEx.Call(kbdHookHandle, uintptr(nCode), wParam, lParam)
	return ret
}

func lowLevelMouseProc(nCode int32, wParam, lParam uintptr) uintptr {
	if nCode >= 0 && hardLockFlag.Load() {
		// Swallow EVERY mouse click, drag, scroll, and move while malicious USB is plugged in
		return 1
	}
	ret, _, _ := procCallNextHookEx.Call(mouseHookHdl, uintptr(nCode), wParam, lParam)
	return ret
}

func installInputHooks() {
	hMod, _, _ := procGetModuleHandleW.Call(0)
	if kbdHookHandle == 0 {
		h, _, _ := procSetWindowsHookExW.Call(whKeyboardLL, kbdHookCb, hMod, 0)
		kbdHookHandle = h
	}
	if mouseHookHdl == 0 {
		h, _, _ := procSetWindowsHookExW.Call(whMouseLL, mouseHookCb, hMod, 0)
		mouseHookHdl = h
	}
}

func removeInputHooks() {
	if kbdHookHandle != 0 {
		procUnhookWindowsHookEx.Call(kbdHookHandle)
		kbdHookHandle = 0
	}
	if mouseHookHdl != 0 {
		procUnhookWindowsHookEx.Call(mouseHookHdl)
		mouseHookHdl = 0
	}
}

func enforceCursorAndTopmost(hwnd uintptr) {
	vx, _, _ := procGetSystemMetrics.Call(smXVirtualScreen)
	vy, _, _ := procGetSystemMetrics.Call(smYVirtualScreen)
	vw, _, _ := procGetSystemMetrics.Call(smCxVirtualScreen)
	vh, _, _ := procGetSystemMetrics.Call(smCyVirtualScreen)
	if vw == 0 || vh == 0 {
		vw, _, _ = procGetSystemMetrics.Call(smCxScreen)
		vh, _, _ = procGetSystemMetrics.Call(smCyScreen)
		vx, vy = 0, 0
	}
	procSetWindowPos.Call(hwnd, hwndTopmost, vx, vy, vw, vh, swpShowWin)
	procBringWindowToTop.Call(hwnd)
	procSetForegroundWindow.Call(hwnd)

	priW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	priH, _, _ := procGetSystemMetrics.Call(smCyScreen)
	cx := int32(priW) / 2
	cy := int32(priH) / 2
	clip := winRect{Left: cx, Top: cy, Right: cx + 1, Bottom: cy + 1}
	procClipCursor.Call(uintptr(unsafe.Pointer(&clip)))
	procSetCursorPos.Call(uintptr(cx), uintptr(cy))
}

func makeGDIFont(height int32, weight int32, face string) uintptr {
	fPtr, _ := syscall.UTF16PtrFromString(face)
	h, _, _ := procCreateFontW.Call(
		uintptr(uint32(-height)), // character height
		0, 0, 0,
		uintptr(weight),
		0, 0, 0,
		1, // DEFAULT_CHARSET
		0, 0,
		5, // CLEARTYPE_QUALITY
		0,
		uintptr(unsafe.Pointer(fPtr)),
	)
	return h
}

func drawTextBox(hdc uintptr, text string, r *winRect, color uintptr, font uintptr, flags uintptr) {
	oldFont, _, _ := procSelectObject.Call(hdc, font)
	procSetTextColor.Call(hdc, color)
	procSetBkMode.Call(hdc, transparentBk)
	tPtr, _ := syscall.UTF16PtrFromString(text)
	procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(tPtr)), ^uintptr(0), uintptr(unsafe.Pointer(r)), flags)
	procSelectObject.Call(hdc, oldFont)
}

func drawRoundedBox(hdc uintptr, left, top, right, bottom, radius int32, fillColor, borderColor uintptr, borderWidth int32) {
	brush, _, _ := procCreateSolidBrush.Call(fillColor)
	pen, _, _ := procCreatePen.Call(0, uintptr(borderWidth), borderColor)
	oldB, _, _ := procSelectObject.Call(hdc, brush)
	oldP, _, _ := procSelectObject.Call(hdc, pen)
	procRoundRect.Call(hdc, uintptr(left), uintptr(top), uintptr(right), uintptr(bottom), uintptr(radius), uintptr(radius))
	procSelectObject.Call(hdc, oldB)
	procSelectObject.Call(hdc, oldP)
	procDeleteObject.Call(brush)
	procDeleteObject.Call(pen)
}

func paintLockScreen(hwnd uintptr) {
	var ps winPaintStruct
	hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
	if hdc == 0 {
		return
	}
	defer procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))

	var cr winRect
	procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&cr)))
	w := cr.Right - cr.Left
	h := cr.Bottom - cr.Top
	if w <= 0 || h <= 0 {
		return
	}

	// Double-buffered offscreen DC to eliminate flicker on pulse ticks
	memDC, _, _ := procCreateCompatibleDC.Call(hdc)
	memBmp, _, _ := procCreateCompatibleBitmap.Call(hdc, uintptr(w), uintptr(h))
	oldBmp, _, _ := procSelectObject.Call(memDC, memBmp)
	defer func() {
		procSelectObject.Call(memDC, oldBmp)
		procDeleteObject.Call(memBmp)
		procDeleteDC.Call(memDC)
	}()

	pulseOn := (lockPulseTick % 2) == 0

	// Deep crimson-obsidian full-screen backdrop
	bgCol := rgbColor(24, 6, 9)
	if pulseOn {
		bgCol = rgbColor(38, 8, 12)
	}
	bgBrush, _, _ := procCreateSolidBrush.Call(bgCol)
	procFillRect.Call(memDC, uintptr(unsafe.Pointer(&cr)), bgBrush)
	procDeleteObject.Call(bgBrush)

	// Center content neatly on primary monitor region inside virtual screen
	vx, _, _ := procGetSystemMetrics.Call(smXVirtualScreen)
	vy, _, _ := procGetSystemMetrics.Call(smYVirtualScreen)
	priW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	priH, _, _ := procGetSystemMetrics.Call(smCyScreen)
	originX := -int32(vx)
	originY := -int32(vy)
	pw := int32(priW)
	ph := int32(priH)
	if pw <= 0 || ph <= 0 {
		originX, originY, pw, ph = 0, 0, w, h
	}

	cardW := int32(980)
	if pw-80 < cardW {
		cardW = pw - 80
	}
	cardH := int32(680)
	if ph-80 < cardH {
		cardH = ph - 80
	}
	cx := originX + (pw-cardW)/2
	cy := originY + (ph-cardH)/2

	borderCol := rgbColor(239, 68, 68)
	if pulseOn {
		borderCol = rgbColor(252, 165, 165)
	}
	// Outer pulsing alert frame
	drawRoundedBox(memDC, cx, cy, cx+cardW, cy+cardH, 24, rgbColor(18, 8, 11), borderCol, 5)

	// Fonts
	fChip := makeGDIFont(18, 800, "Segoe UI")
	fTitle := makeGDIFont(44, 900, "Segoe UI")
	fInstr := makeGDIFont(25, 900, "Segoe UI")
	fAmber := makeGDIFont(20, 800, "Segoe UI")
	fDetail := makeGDIFont(18, 600, "Consolas")
	fCam := makeGDIFont(18, 700, "Segoe UI")
	fFoot := makeGDIFont(15, 600, "Segoe UI")
	defer func() {
		for _, f := range []uintptr{fChip, fTitle, fInstr, fAmber, fDetail, fCam, fFoot} {
			procDeleteObject.Call(f)
		}
	}()

	lockInfoMu.Lock()
	info := lockInfoState
	lockInfoMu.Unlock()

	// Top chip pill
	drawRoundedBox(memDC, cx+70, cy+28, cx+cardW-70, cy+66, 16, rgbColor(69, 10, 10), rgbColor(239, 68, 68), 2)
	rChip := winRect{Left: cx + 70, Top: cy + 28, Right: cx + cardW - 70, Bottom: cy + 66}
	drawTextBox(memDC, "CERBERUS - USB SENTINEL v3.0  |  HARD LOCKDOWN  |  INPUT & SHUTDOWN TERKUNCI", &rChip, rgbColor(254, 202, 202), fChip, dtCenter|dtVCenter|dtSingleLine|dtNoPrefix)

	// Giant Headline
	rTitle := winRect{Left: cx + 36, Top: cy + 84, Right: cx + cardW - 36, Bottom: cy + 152}
	drawTextBox(memDC, "USB BAHAYA DAN DIHENTIKAN PAKSA", &rTitle, rgbColor(255, 255, 255), fTitle, dtCenter|dtVCenter|dtSingleLine|dtNoPrefix)

	// Red Instruction Banner
	instrBg := rgbColor(220, 38, 38)
	if pulseOn {
		instrBg = rgbColor(185, 28, 28)
	}
	drawRoundedBox(memDC, cx+48, cy+162, cx+cardW-48, cy+222, 14, instrBg, rgbColor(254, 202, 202), 2)
	rInstr := winRect{Left: cx + 48, Top: cy + 162, Right: cx + cardW - 48, Bottom: cy + 222}
	drawTextBox(memDC, "CABUT FLASHDISK SEKARANG UNTUK MELANJUTKAN!", &rInstr, rgbColor(255, 255, 255), fInstr, dtCenter|dtVCenter|dtSingleLine|dtNoPrefix)

	// Amber Non-Execution Guarantee Banner
	drawRoundedBox(memDC, cx+48, cy+236, cx+cardW-48, cy+284, 12, rgbColor(58, 32, 6), rgbColor(245, 158, 11), 2)
	rAmber := winRect{Left: cx + 48, Top: cy + 236, Right: cx + cardW - 48, Bottom: cy + 284}
	drawTextBox(memDC, "FILE DI DALAM FLASHDISK TIDAK AKAN DIEKSEKUSI", &rAmber, rgbColor(253, 230, 138), fAmber, dtCenter|dtVCenter|dtSingleLine|dtNoPrefix)

	// Threat Detail Panel
	drawRoundedBox(memDC, cx+48, cy+300, cx+cardW-48, cy+518, 14, rgbColor(28, 12, 16), rgbColor(127, 29, 29), 2)
	var sb strings.Builder
	devName := info.DeviceName
	if devName == "" {
		devName = "USB Storage Tidak Dikenal"
	}
	sb.WriteString(fmt.Sprintf("PERANGKAT  : %s\r\n", devName))
	sb.WriteString(fmt.Sprintf("DRIVE / ID : %s   |   Serial: %s\r\n", info.MountPath, info.Serial))
	sb.WriteString(fmt.Sprintf("ANCAMAN    : %d file berbahaya terdeteksi oleh 3-Layer Inspector:\r\n", len(info.SuspiciousFiles)))
	maxShow := 4
	if len(info.SuspiciousFiles) < maxShow {
		maxShow = len(info.SuspiciousFiles)
	}
	for i := 0; i < maxShow; i++ {
		line := info.SuspiciousFiles[i]
		if len(line) > 84 {
			line = line[:81] + "..."
		}
		sb.WriteString(fmt.Sprintf("  > %s\r\n", line))
	}
	if len(info.SuspiciousFiles) > maxShow {
		sb.WriteString(fmt.Sprintf("  ... dan %d file berbahaya lainnya\r\n", len(info.SuspiciousFiles)-maxShow))
	}
	rDetail := winRect{Left: cx + 68, Top: cy + 314, Right: cx + cardW - 68, Bottom: cy + 508}
	drawTextBox(memDC, sb.String(), &rDetail, rgbColor(254, 226, 226), fDetail, dtLeft|dtWordBreak|dtNoPrefix)

	// Camera & WhatsApp Live Status Strip
	camText := info.CameraStatus
	if camText == "" {
		camText = "[KAMERA] Mengambil foto penyusup & mengirim notifikasi ke WhatsApp..."
	}
	drawRoundedBox(memDC, cx+48, cy+532, cx+cardW-48, cy+582, 12, rgbColor(15, 23, 42), rgbColor(56, 189, 248), 2)
	rCam := winRect{Left: cx + 62, Top: cy + 532, Right: cx + cardW - 62, Bottom: cy + 582}
	drawTextBox(memDC, camText, &rCam, rgbColor(186, 230, 253), fCam, dtCenter|dtVCenter|dtSingleLine|dtNoPrefix)

	// Hard Lock Status Strip
	rStatus := winRect{Left: cx + 48, Top: cy + 594, Right: cx + cardW - 48, Bottom: cy + 628}
	drawTextBox(memDC, "KEYBOARD & MOUSE: TERKUNCI   |   SHUTDOWN LAPTOP: DIBLOKIR   |   VOLUME: 100%   |   SIRINE: AKTIF", &rStatus, rgbColor(248, 113, 113), fFoot, dtCenter|dtVCenter|dtSingleLine|dtNoPrefix)

	// Footer
	rFoot := winRect{Left: cx + 48, Top: cy + 634, Right: cx + cardW - 48, Bottom: cy + 668}
	drawTextBox(memDC, "Cerberus - USB Sentinel by SteVenJr Studio  ·  Akses terbuka otomatis segera setelah flashdisk dicabut secara fisik", &rFoot, rgbColor(148, 163, 184), fFoot, dtCenter|dtVCenter|dtSingleLine|dtNoPrefix)

	procBitBlt.Call(hdc, 0, 0, uintptr(w), uintptr(h), memDC, 0, 0, srcCopy)
}

func lockWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmQueryEndSession:
		if hardLockFlag.Load() {
			// Actively block Windows Shutdown / Restart / Sign-Out while malicious USB is plugged in!
			go abortPendingShutdown()
			return 0
		}
		return 1
	case wmEndSession:
		if hardLockFlag.Load() {
			return 0
		}
		return 0
	case wmClose, wmSysCommand:
		if hardLockFlag.Load() {
			return 0
		}
	case wmEraseBkgnd:
		return 1
	case wmPaint:
		paintLockScreen(hwnd)
		return 0
	case wmTimer:
		if wParam == lockTimerID && hardLockFlag.Load() {
			lockPulseTick++
			enforceCursorAndTopmost(hwnd)
			procInvalidateRect.Call(hwnd, 0, 0)
			if lockPulseTick%3 == 0 {
				go abortPendingShutdown()
			}
			return 0
		}
	case wmAppEngageLock:
		hardLockFlag.Store(true)
		reasonPtr, _ := syscall.UTF16PtrFromString("CERBERUS - USB SENTINEL: FLASHDISK BAHAYA MASIH TERCOLOK! CABUT FLASHDISK SEKARANG SEBELUM SHUTDOWN!")
		procShutdownBlockReasonCreate.Call(hwnd, uintptr(unsafe.Pointer(reasonPtr)))
		procSetThreadExecutionState.Call(uintptr(esContinuous | esSystemRequired | esDisplayRequired))
		installInputHooks()
		enforceCursorAndTopmost(hwnd)
		procShowWindow.Call(hwnd, swShow)
		procInvalidateRect.Call(hwnd, 0, 1)
		procSetTimer.Call(hwnd, lockTimerID, 200, 0)
		return 0
	case wmAppReleaseLock:
		hardLockFlag.Store(false)
		procKillTimer.Call(hwnd, lockTimerID)
		removeInputHooks()
		procClipCursor.Call(0)
		procShutdownBlockReasonDestroy.Call(hwnd)
		procSetThreadExecutionState.Call(uintptr(esContinuous))
		procShowWindow.Call(hwnd, swHide)
		return 0
	case wmAppRefreshPaint:
		if hardLockFlag.Load() {
			procInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

// Starts the dedicated Win32 OS thread owning the anti-shutdown handler, LL keyboard/mouse hooks, and fullscreen lock shield.
func initWindowsGuard() {
	guardInitOnce.Do(func() {
		wndProcCb = syscall.NewCallback(lockWndProc)
		kbdHookCb = syscall.NewCallback(lowLevelKeyboardProc)
		mouseHookCb = syscall.NewCallback(lowLevelMouseProc)

		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			// Ask Windows to query Cerberus FIRST before terminating any other app on shutdown
			procSetProcessShutdownParams.Call(0x4FF, 0)

			hInst, _, _ := procGetModuleHandleW.Call(0)
			className, _ := syscall.UTF16PtrFromString("CerberusLockShieldClass")
			winTitle, _ := syscall.UTF16PtrFromString("Cerberus Lock Shield")

			wc := winWndClassExW{
				CbSize:        uint32(unsafe.Sizeof(winWndClassExW{})),
				LpfnWndProc:   wndProcCb,
				HInstance:     hInst,
				LpszClassName: className,
			}
			procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

			hwnd, _, _ := procCreateWindowExW.Call(
				wsExTopmost|wsExToolWindow,
				uintptr(unsafe.Pointer(className)),
				uintptr(unsafe.Pointer(winTitle)),
				wsPopup,
				0, 0, 1280, 720,
				0, 0, hInst, 0,
			)
			lockHwnd = hwnd
			close(lockHwndReady)

			var m winMsg
			for {
				ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
				if int32(ret) <= 0 {
					break
				}
				procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
				procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
			}
		}()
	})
}

func activateHardLockdown(info LockdownInfo) {
	<-lockHwndReady
	lockInfoMu.Lock()
	lockInfoState = info
	lockInfoMu.Unlock()
	if lockHwnd != 0 {
		procPostMessageW.Call(lockHwnd, wmAppEngageLock, 0, 0)
	}
}

func updateHardLockdownInfo(info LockdownInfo) {
	lockInfoMu.Lock()
	lockInfoState = info
	lockInfoMu.Unlock()
	if lockHwnd != 0 && hardLockFlag.Load() {
		procPostMessageW.Call(lockHwnd, wmAppRefreshPaint, 0, 0)
	}
}

func releaseHardLockdown() {
	if !hardLockFlag.Load() {
		return
	}
	if lockHwnd != 0 {
		procPostMessageW.Call(lockHwnd, wmAppReleaseLock, 0, 0)
	}
}

func isHardLockEngaged() bool {
	return hardLockFlag.Load()
}
