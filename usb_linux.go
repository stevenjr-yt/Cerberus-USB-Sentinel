//go:build !windows

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func initWindowsGuard()                       {}
func activateHardLockdown(info LockdownInfo)  {}
func updateHardLockdownInfo(info LockdownInfo) {}
func releaseHardLockdown()                    {}
func isHardLockEngaged() bool                 { return false }
func startContinuousAlarm()                   {}
func stopContinuousAlarm()                    {}
func playTestAlertSound()                     {}
func killOtherInstances()                     {}

func isDriveStillMounted(mountPath string) bool {
	if mountPath == "" || mountPath == "-" || strings.HasPrefix(mountPath, "HP /") {
		return false
	}
	fi, err := os.Stat(mountPath)
	return err == nil && fi.IsDir()
}

func captureIntruderPhoto() ([]byte, string) {
	if _, err := exec.LookPath("ffmpeg"); err == nil {
		tmp := filepath.Join(os.TempDir(), fmt.Sprintf("cerberus_cam_%d.jpg", time.Now().UnixNano()))
		defer os.Remove(tmp)
		cmd := exec.Command("ffmpeg", "-y", "-f", "video4linux2", "-i", "/dev/video0", "-frames:v", "1", "-q:v", "4", tmp)
		if cmd.Run() == nil {
			if data, err := os.ReadFile(tmp); err == nil && isValidJPEG(data) {
				return data, "Kamera Linux (v4l2/ffmpeg)"
			}
		}
	}
	return nil, "Kamera tidak tersedia di host Linux"
}

func safeEjectUSB(mountPath string) bool {
	if mountPath == "" || mountPath == "-" {
		return false
	}
	_ = exec.Command("sync").Run()
	return exec.Command("umount", mountPath).Run() == nil
}

func showNativePopup(title, message string) {}
func openDesktopWindow(url string)          {}
func bringOrOpenDashboard(url string)       {}

func detectUSBDevices() []DetectedUSB {
	var result []DetectedUSB
	out, err := exec.Command("lsblk", "-J", "-o", "NAME,TRAN,MODEL,SERIAL,MOUNTPOINT,VENDOR").Output()
	if err != nil {
		return result
	}
	type blk struct {
		Name       string `json:"name"`
		Tran       string `json:"tran"`
		Model      string `json:"model"`
		Serial     string `json:"serial"`
		Mountpoint string `json:"mountpoint"`
		Vendor     string `json:"vendor"`
		Children   []blk  `json:"children"`
	}
	var parsed struct {
		Blockdevices []blk `json:"blockdevices"`
	}
	if json.Unmarshal(out, &parsed) != nil {
		return result
	}
	for _, d := range parsed.Blockdevices {
		if strings.EqualFold(d.Tran, "usb") {
			mp := d.Mountpoint
			if mp == "" {
				for _, ch := range d.Children {
					if ch.Mountpoint != "" {
						mp = ch.Mountpoint
						break
					}
				}
			}
			if mp == "" {
				mp = "-"
			}
			ser := strings.TrimSpace(d.Serial)
			if ser == "" {
				ser = "USB-" + d.Name
			}
			name := strings.TrimSpace(strings.TrimSpace(d.Vendor) + " " + strings.TrimSpace(d.Model))
			if name == "" {
				name = "USB Flash Drive"
			}
			result = append(result, DetectedUSB{
				Serial:     ser,
				DeviceName: name,
				VidPid:     "USB/" + d.Name,
				MountPath:  mp,
				DeviceType: "USB_STORAGE",
			})
		}
	}
	return result
}

func terminateUSBProcesses(mountPath, serial string) int { return 0 }

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func collectPlatformHostInfo() HostInfo {
	info := HostInfo{
		Model:       "Linux Workstation",
		OSName:      "Linux (64-bit)",
		CPU:         "-",
		RAMSummary:  "-",
		NetworkName: "Lokal / Ethernet",
	}

	vendor := readTrim("/sys/class/dmi/id/sys_vendor")
	product := readTrim("/sys/class/dmi/id/product_name")
	combined := strings.TrimSpace(vendor + " " + product)
	if strings.HasPrefix(strings.ToLower(product), strings.ToLower(vendor)) && vendor != "" {
		combined = product
	}
	if combined != "" {
		info.Model = combined
	}

	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				info.OSName = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
				break
			}
		}
	}

	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "model name") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					info.CPU = strings.Join(strings.Fields(parts[1]), " ")
					break
				}
			}
		}
	}

	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var totalKB, availKB int64
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if fields[0] == "MemTotal:" {
					totalKB, _ = strconv.ParseInt(fields[1], 10, 64)
				} else if fields[0] == "MemAvailable:" {
					availKB, _ = strconv.ParseInt(fields[1], 10, 64)
				}
			}
		}
		if totalKB > 0 {
			totalGB := float64(totalKB) / (1024.0 * 1024.0)
			freeGB := float64(availKB) / (1024.0 * 1024.0)
			usedGB := totalGB - freeGB
			if usedGB < 0 {
				usedGB = 0
			}
			info.RAMSummary = fmt.Sprintf("%.1f GB (Terpakai %.1f GB · Sisa %.1f GB)", totalGB, usedGB, freeGB)
		}
	}

	if out, err := exec.Command("nmcli", "-t", "-f", "ACTIVE,NAME,TYPE", "connection", "show", "--active").Output(); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			parts := strings.Split(line, ":")
			if len(parts) >= 3 && parts[0] == "yes" && parts[2] != "loopback" {
				info.NetworkName = fmt.Sprintf("%s (%s)", parts[1], parts[2])
				break
			}
		}
	} else if out, err := exec.Command("iwgetid", "-r").Output(); err == nil && strings.TrimSpace(string(out)) != "" {
		info.NetworkName = strings.TrimSpace(string(out))
	}
	return info
}
