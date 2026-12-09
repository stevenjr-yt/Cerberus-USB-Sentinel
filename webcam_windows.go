//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	avicap32                = syscall.NewLazyDLL("avicap32.dll")
	procCapCreateCaptureW   = avicap32.NewProc("capCreateCaptureWindowW")
	procSendMessageW        = user32.NewProc("SendMessageW")
	procDestroyWindowCam    = user32.NewProc("DestroyWindow")
)

const (
	wmCapDriverConnect    = 0x040A // WM_CAP_START + 10
	wmCapDriverDisconnect = 0x040B // WM_CAP_START + 11
	wmCapSaveDIBA         = 0x0419 // WM_CAP_START + 25
	wmCapSaveDIBW         = 0x047D // WM_CAP_UNICODE_START + 25
	wmCapSetPreview       = 0x0432 // WM_CAP_START + 50
	wmCapSetPreviewRate   = 0x0434 // WM_CAP_START + 52
	wmCapGrabFrame        = 0x043C // WM_CAP_START + 60
)

// Tier 1: Native Windows 10/11 WinRT MediaCapture (supports modern UVC & MIPI laptop webcams with auto-exposure)
func captureWebcamWinRT() ([]byte, error) {
	tmpDir := os.TempDir()
	fileName := fmt.Sprintf("cerberus_cam_%d.jpg", time.Now().UnixNano())
	fullPath := filepath.Join(tmpDir, fileName)
	defer os.Remove(fullPath)

	safeDir := strings.ReplaceAll(tmpDir, "'", "''")
	safeName := strings.ReplaceAll(fileName, "'", "''")

	ps := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
  $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`+"`"+`1'
})[0]
$asTaskAction = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
  $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction'
})[0]
function Await-Action($act) {
  $t = $asTaskAction.Invoke($null, @($act))
  if (-not $t.Wait(6500)) { throw 'timeout' }
  if ($t.IsFaulted) { throw $t.Exception }
}
function Await-Op($op, $resType) {
  $t = $asTaskGeneric.MakeGenericMethod($resType).Invoke($null, @($op))
  if (-not $t.Wait(6500)) { throw 'timeout' }
  if ($t.IsFaulted) { throw $t.Exception }
  return $t.Result
}
[Windows.Media.Capture.MediaCapture, Windows.Media.Capture, ContentType = WindowsRuntime] | Out-Null
[Windows.Media.Capture.MediaCaptureInitializationSettings, Windows.Media.Capture, ContentType = WindowsRuntime] | Out-Null
[Windows.Media.Capture.StreamingCaptureMode, Windows.Media.Capture, ContentType = WindowsRuntime] | Out-Null
[Windows.Media.MediaProperties.ImageEncodingProperties, Windows.Media.MediaProperties, ContentType = WindowsRuntime] | Out-Null
[Windows.Storage.StorageFolder, Windows.Storage, ContentType = WindowsRuntime] | Out-Null
[Windows.Storage.StorageFile, Windows.Storage, ContentType = WindowsRuntime] | Out-Null
[Windows.Storage.CreationCollisionOption, Windows.Storage, ContentType = WindowsRuntime] | Out-Null

$mc = New-Object Windows.Media.Capture.MediaCapture
try {
  $cfg = New-Object Windows.Media.Capture.MediaCaptureInitializationSettings
  $cfg.StreamingCaptureMode = [Windows.Media.Capture.StreamingCaptureMode]::Video
  Await-Action ($mc.InitializeAsync($cfg))
  Start-Sleep -Milliseconds 420
  $folder = Await-Op ([Windows.Storage.StorageFolder]::GetFolderFromPathAsync('%s')) ([Windows.Storage.StorageFolder])
  $file = Await-Op ($folder.CreateFileAsync('%s', [Windows.Storage.CreationCollisionOption]::ReplaceExisting)) ([Windows.Storage.StorageFile])
  $props = [Windows.Media.MediaProperties.ImageEncodingProperties]::CreateJpeg()
  Await-Action ($mc.CapturePhotoToStorageFileAsync($props, $file))
  Write-Output 'OK'
} finally {
  if ($mc) { $mc.Dispose() }
}
`, safeDir, safeName)

	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()

	data, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, err
	}
	if !isValidJPEG(data) {
		return nil, fmt.Errorf("winrt jpeg invalid (%d bytes)", len(data))
	}
	return data, nil
}

// Tier 2: Pure Win32 avicap32.dll fallback (zero PowerShell, 6-frame exposure warmup, pure-Go BMP->JPEG)
func captureWebcamVFW() ([]byte, error) {
	type res struct {
		data []byte
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		tmpBmp := filepath.Join(os.TempDir(), fmt.Sprintf("cerberus_vfw_%d.bmp", time.Now().UnixNano()))
		defer os.Remove(tmpBmp)

		titlePtr, _ := syscall.UTF16PtrFromString("CerberusCam")
		hwnd, _, _ := procCapCreateCaptureW.Call(
			uintptr(unsafe.Pointer(titlePtr)),
			0, // Hidden window (no WS_VISIBLE)
			0, 0, 640, 480,
			0, 0,
		)
		if hwnd == 0 {
			ch <- res{nil, fmt.Errorf("capCreateCaptureWindowW failed")}
			return
		}
		defer procDestroyWindowCam.Call(hwnd)

		connected := false
		for drvIdx := uintptr(0); drvIdx < 2; drvIdx++ {
			ret, _, _ := procSendMessageW.Call(hwnd, wmCapDriverConnect, drvIdx, 0)
			if ret != 0 {
				connected = true
				break
			}
		}
		if !connected {
			ch <- res{nil, fmt.Errorf("no VFW capture driver")}
			return
		}
		defer procSendMessageW.Call(hwnd, wmCapDriverDisconnect, 0, 0)

		procSendMessageW.Call(hwnd, wmCapSetPreviewRate, 33, 0)
		procSendMessageW.Call(hwnd, wmCapSetPreview, 0, 0)

		// Warm up auto-exposure across 6 frames so capture isn't dark
		for i := 0; i < 6; i++ {
			procSendMessageW.Call(hwnd, wmCapGrabFrame, 0, 0)
			time.Sleep(110 * time.Millisecond)
		}

		pathUTF16, _ := syscall.UTF16PtrFromString(tmpBmp)
		saved, _, _ := procSendMessageW.Call(hwnd, wmCapSaveDIBW, 0, uintptr(unsafe.Pointer(pathUTF16)))
		if saved == 0 {
			ansiBytes := append([]byte(tmpBmp), 0)
			procSendMessageW.Call(hwnd, wmCapSaveDIBA, 0, uintptr(unsafe.Pointer(&ansiBytes[0])))
		}

		bmpBytes, err := os.ReadFile(tmpBmp)
		if err != nil {
			ch <- res{nil, err}
			return
		}
		jpgBytes, err := encodeBMPToJPEG(bmpBytes, 84)
		if err != nil {
			ch <- res{nil, err}
			return
		}
		ch <- res{jpgBytes, nil}
	}()

	select {
	case out := <-ch:
		return out.data, out.err
	case <-time.After(6 * time.Second):
		return nil, fmt.Errorf("vfw capture timeout")
	}
}

// Captures a crisp JPEG snapshot from the laptop webcam (silent, auto-closes camera LED immediately).
func captureIntruderPhoto() ([]byte, string) {
	if jpg, err := captureWebcamWinRT(); err == nil && isValidJPEG(jpg) {
		return jpg, "Kamera Laptop (WinRT MediaCapture)"
	}
	if jpg, err := captureWebcamVFW(); err == nil && isValidJPEG(jpg) {
		return jpg, "Kamera Laptop (Win32 AVICap)"
	}
	return nil, "Kamera tidak tersedia / dinonaktifkan di privasi Windows"
}
