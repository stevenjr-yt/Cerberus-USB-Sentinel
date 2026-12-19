package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type SystemThreat struct {
	Path        string `json:"path"`
	Name        string `json:"name"`
	Reason      string `json:"reason"`
	Size        int64  `json:"size"`
	DetectedAt  string `json:"detected_at"`
	Quarantined bool   `json:"quarantined"`
}

var (
	sysScanMu       sync.Mutex
	sysThreats      = []SystemThreat{}
	sysLastScanTime = "-"
	sysScannedCount = 0
	sysWatcherOn    = true
	quarantineDir   string
)

func getDefaultWatchDirs() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	candidates := []string{
		filepath.Join(home, "Downloads"),
		filepath.Join(home, "Desktop"),
		filepath.Join(home, "Documents"),
	}
	var dirs []string
	for _, d := range candidates {
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			dirs = append(dirs, d)
		}
	}
	return dirs
}

func getQuarantineDir() string {
	if quarantineDir != "" {
		return quarantineDir
	}
	base := filepath.Dir(storeFilePath)
	if base == "" || base == "." {
		base = "."
	}
	quarantineDir = filepath.Join(base, "Quarantine")
	_ = os.MkdirAll(quarantineDir, 0755)
	return quarantineDir
}

// inspectSinglePath runs the existing 3-Layer Content Inspector on a single local file.
func inspectSinglePath(fullPath string, size int64) (bool, string) {
	ext := strings.ToLower(filepath.Ext(fullPath))
	base := strings.ToLower(filepath.Base(fullPath))
	if ext == ".quarantine" || strings.Contains(fullPath, "Quarantine") {
		return false, ""
	}
	if strings.Contains(base, "cerberus") || strings.Contains(base, "dcsc_edr") {
		return false, ""
	}
	if size <= 0 || size > 64*1024*1024 {
		return false, ""
	}
	return inspectFileThreat(fullPath, filepath.Base(fullPath))
}

func scanDirectoriesForThreats(roots []string, maxFiles int) ([]SystemThreat, int) {
	if maxFiles <= 0 {
		maxFiles = 4000
	}
	found := []SystemThreat{}
	scanned := 0
	for _, root := range roots {
		if root == "" {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				name := strings.ToLower(d.Name())
				if name == ".git" || name == "node_modules" || name == "quarantine" || name == "windows" || name == "program files" {
					return filepath.SkipDir
				}
				return nil
			}
			if scanned >= maxFiles {
				return fs.SkipAll
			}
			scanned++
			info, ierr := d.Info()
			if ierr != nil {
				return nil
			}
			if susp, reason := inspectSinglePath(path, info.Size()); susp {
				found = append(found, SystemThreat{
					Path:       path,
					Name:       d.Name(),
					Reason:     reason,
					Size:       info.Size(),
					DetectedAt: time.Now().Format("2006-01-02 15:04:05"),
				})
			}
			return nil
		})
	}
	return found, scanned
}

// startLocalFileWatcher monitors Downloads, Desktop, and Documents in real-time.
// If a new dangerous file suddenly appears, it sends a WhatsApp alert (WITHOUT webcam;
// webcam capture is strictly reserved for malicious USB plug events).
func startLocalFileWatcher() {
	seen := map[string]bool{}
	dirs := getDefaultWatchDirs()
	// Initial baseline snapshot so existing files do not spam alerts
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				seen[filepath.Join(dir, e.Name())] = true
			}
		}
	}

	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		mu.Lock()
		enabled := store.ProtectionEnabled
		mu.Unlock()
		if !enabled {
			continue
		}

		for _, dir := range getDefaultWatchDirs() {
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				full := filepath.Join(dir, e.Name())
				if seen[full] {
					continue
				}
				seen[full] = true
				info, ierr := e.Info()
				if ierr != nil {
					continue
				}
				if susp, reason := inspectSinglePath(full, info.Size()); susp {
					threat := SystemThreat{
						Path:       full,
						Name:       e.Name(),
						Reason:     reason,
						Size:       info.Size(),
						DetectedAt: time.Now().Format("2006-01-02 15:04:05"),
					}
					sysScanMu.Lock()
					sysThreats = append([]SystemThreat{threat}, sysThreats...)
					if len(sysThreats) > 100 {
						sysThreats = sysThreats[:100]
					}
					sysScanMu.Unlock()

					host := getHostInfo(false)
					msg := fmt.Sprintf(
						"🚨 *CERBERUS REAL-TIME FILE ALERT* 🚨\n"+
							"File mencurigakan/berbahaya tiba-tiba masuk ke sistem!\n\n"+
							"📄 *File:* %s\n"+
							"📂 *Lokasi:* %s\n"+
							"⚠️ *Deteksi:* %s\n"+
							"💻 *Perangkat:* %s (%s)\n"+
							"🌐 *IP Lokal:* %s | *Wi-Fi:* %s\n"+
							"🕒 *Waktu:* %s\n\n"+
							"Buka dashboard Cerberus untuk Karantina / Bersihkan file.",
						e.Name(), full, reason, host.Hostname, host.Username,
						host.LocalIP, host.NetworkName, threat.DetectedAt,
					)
					// Alert WhatsApp without webcam (webcam only on USB plug)
					go func(body, fname string) {
						ok, errStr := sendWhatsAppWithPhoto(body, nil, "local-file-"+fname)
						mu.Lock()
						alertSeq++
						store.Logs = append([]AlertLog{{
							ID:           alertSeq,
							Waktu:        time.Now().Format("15:04:05"),
							Severity:     "CRITICAL",
							EventType:    "LOCAL_MALWARE_DROP",
							DeviceSerial: "LOCAL-PC",
							Message:      fmt.Sprintf("File berbahaya terdeteksi masuk: %s (%s)", fname, reason),
							WhatsAppSent: ok,
							WhatsAppErr:  errStr,
						}}, store.Logs...)
						if len(store.Logs) > 80 {
							store.Logs = store.Logs[:80]
						}
						saveStoreLocked()
						mu.Unlock()
					}(msg, e.Name())
				}
			}
		}
	}
}

func registerSystemScannerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/system-threats", func(w http.ResponseWriter, r *http.Request) {
		sysScanMu.Lock()
		resp := map[string]interface{}{
			"ok":            true,
			"watcher_on":    sysWatcherOn,
			"last_scan":     sysLastScanTime,
			"scanned_count": sysScannedCount,
			"threats":       sysThreats,
			"quarantine":    getQuarantineDir(),
		}
		sysScanMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("/api/scan-system", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Path string `json:"path"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		roots := getDefaultWatchDirs()
		if strings.TrimSpace(req.Path) != "" {
			roots = []string{strings.TrimSpace(req.Path)}
		}
		found, count := scanDirectoriesForThreats(roots, 5000)
		sysScanMu.Lock()
		sysThreats = found
		sysScannedCount = count
		sysLastScanTime = time.Now().Format("2006-01-02 15:04:05")
		sysScanMu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"ok":            true,
			"scanned_count": count,
			"threats_count": len(found),
			"threats":       found,
			"last_scan":     sysLastScanTime,
		})
	})

	mux.HandleFunc("/api/quarantine", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Path   string `json:"path"`
			Delete bool   `json:"delete"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Path) == "" {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}
		target := filepath.Clean(req.Path)
		var actionErr error
		actionLabel := "Karantina"
		if req.Delete {
			actionLabel = "Hapus Permanen"
			actionErr = os.Remove(target)
		} else {
			qDir := getQuarantineDir()
			dest := filepath.Join(qDir, fmt.Sprintf("%d_%s.quarantine", time.Now().Unix(), filepath.Base(target)))
			actionErr = os.Rename(target, dest)
		}
		if actionErr != nil {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"ok": false, "error": actionErr.Error()})
			return
		}

		sysScanMu.Lock()
		for i := range sysThreats {
			if filepath.Clean(sysThreats[i].Path) == target {
				sysThreats[i].Quarantined = true
			}
		}
		sysScanMu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"ok":     true,
			"action": actionLabel,
			"path":   target,
		})
	})
}
