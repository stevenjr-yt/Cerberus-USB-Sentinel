//go:build windows

package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// ensureWindowsShortcuts copies Cerberus.exe to %LOCALAPPDATA%\Cerberus\Cerberus.exe
// and creates both a Desktop (Homescreen) shortcut and a Start Menu shortcut automatically.
func ensureWindowsShortcuts() {
	exePath, err := os.Executable()
	if err != nil || exePath == "" {
		return
	}
	exePath, _ = filepath.Abs(exePath)

	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		return
	}
	installDir := filepath.Join(localAppData, "Cerberus")
	_ = os.MkdirAll(installDir, 0755)
	targetExe := filepath.Join(installDir, "Cerberus.exe")

	// Copy running binary to %LOCALAPPDATA%\Cerberus\Cerberus.exe if running from elsewhere (e.g. Downloads / USB)
	if !strings.EqualFold(filepath.Clean(exePath), filepath.Clean(targetExe)) {
		if src, err := os.Open(exePath); err == nil {
			tmpDst := targetExe + ".tmp"
			if dst, err := os.Create(tmpDst); err == nil {
				_, copyErr := io.Copy(dst, src)
				dst.Close()
				if copyErr == nil {
					_ = os.Rename(tmpDst, targetExe)
				} else {
					_ = os.Remove(tmpDst)
				}
			}
			src.Close()
		}
	}

	// Fallback to current exePath if copy failed (e.g. target already running)
	shortcutTarget := targetExe
	if _, err := os.Stat(shortcutTarget); err != nil {
		shortcutTarget = exePath
	}

	escapedTarget := strings.ReplaceAll(shortcutTarget, "'", "''")
	escapedDir := strings.ReplaceAll(filepath.Dir(shortcutTarget), "'", "''")
	psScript := `
$WshShell = New-Object -ComObject WScript.Shell
$targets = New-Object System.Collections.Generic.HashSet[string]
$d1 = [Environment]::GetFolderPath('Desktop')
if ($d1 -and (Test-Path $d1)) { [void]$targets.Add((Join-Path $d1 'Cerberus - USB Sentinel.lnk')) }
$d2 = Join-Path $env:USERPROFILE 'Desktop'
if (Test-Path $d2) { [void]$targets.Add((Join-Path $d2 'Cerberus - USB Sentinel.lnk')) }
$d3 = Join-Path $env:USERPROFILE 'OneDrive\Desktop'
if (Test-Path $d3) { [void]$targets.Add((Join-Path $d3 'Cerberus - USB Sentinel.lnk')) }
$sm = [Environment]::GetFolderPath('Programs')
if ($sm -and (Test-Path $sm)) { [void]$targets.Add((Join-Path $sm 'Cerberus - USB Sentinel.lnk')) }
foreach ($lnkPath in $targets) {
  try {
    $sc = $WshShell.CreateShortcut($lnkPath)
    $sc.TargetPath = '` + escapedTarget + `'
    $sc.WorkingDirectory = '` + escapedDir + `'
    $sc.IconLocation = '` + escapedTarget + `,0'
    $sc.Description = 'Cerberus - USB Sentinel v3.5.8 (by SteVenJr Studio)'
    $sc.Save()
  } catch {}
}
`
	cmd := exec.Command("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-Command", psScript)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
}
