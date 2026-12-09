package main

import (
	"archive/zip"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func createTestJAR(t *testing.T, path, className, payload string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	w, err := zw.Create(className)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(payload))
	_ = zw.Close()
}

func TestHybridContentInspector(t *testing.T) {
	tmp := t.TempDir()

	// 1. Clean Web JS -> MUST PASS AS CLEAN (zero false positive!)
	cleanJS := filepath.Join(tmp, "app.js")
	_ = os.WriteFile(cleanJS, []byte(`document.querySelector('#btn').addEventListener('click', () => console.log('Hello Web!'));`), 0644)
	if bad, lbl := inspectFileThreat(cleanJS, "app.js"); bad {
		t.Fatalf("clean web JS falsely flagged: %s", lbl)
	}

	// 2. Malicious WSH JS -> MUST BE CAUGHT!
	evilJS := filepath.Join(tmp, "dropper.js")
	_ = os.WriteFile(evilJS, []byte(`var sh = new ActiveXObject("WScript.Shell"); sh.Run("cmd.exe /c whoami");`), 0644)
	if bad, lbl := inspectFileThreat(evilJS, "dropper.js"); !bad {
		t.Fatalf("malicious WSH JS was missed!")
	} else {
		t.Logf("Caught malicious JS: %s", lbl)
	}

	// 3. Clean Python assignment -> MUST PASS AS CLEAN!
	cleanPY := filepath.Join(tmp, "kalkulator.py")
	_ = os.WriteFile(cleanPY, []byte("a = 10\nb = 20\nprint('Hasil:', a + b)\n"), 0644)
	if bad, lbl := inspectFileThreat(cleanPY, "kalkulator.py"); bad {
		t.Fatalf("clean Python script falsely flagged: %s", lbl)
	}

	// 4. Clean Java .jar -> MUST PASS AS CLEAN!
	cleanJAR := filepath.Join(tmp, "tugas_oop.jar")
	createTestJAR(t, cleanJAR, "Main.class", "java/lang/System out println Halo Dunia")
	if bad, lbl := inspectFileThreat(cleanJAR, "tugas_oop.jar"); bad {
		t.Fatalf("clean JAR falsely flagged: %s", lbl)
	}

	// 5. Malicious Java .jar with ProcessBuilder -> MUST BE CAUGHT!
	evilJAR := filepath.Join(tmp, "payload.jar")
	createTestJAR(t, evilJAR, "Evil.class", "java/lang/ProcessBuilder cmd.exe /c calc")
	if bad, lbl := inspectFileThreat(evilJAR, "payload.jar"); !bad {
		t.Fatalf("malicious JAR was missed!")
	} else {
		t.Logf("Caught malicious JAR: %s", lbl)
	}

	// 6. Disguised Windows PE .exe renamed to tugas_kuliah.pdf -> MUST BE CAUGHT!
	disguisedPDF := filepath.Join(tmp, "tugas_kuliah.pdf")
	peBytes := make([]byte, 256)
	peBytes[0], peBytes[1] = 'M', 'Z'
	peBytes[0x3C] = 0x80
	copy(peBytes[0x80:0x84], []byte{'P', 'E', 0, 0})
	_ = os.WriteFile(disguisedPDF, peBytes, 0644)
	if bad, lbl := inspectFileThreat(disguisedPDF, "tugas_kuliah.pdf"); !bad || !strings.Contains(lbl, "DISGUISED PE") {
		t.Fatalf("disguised PE PDF was missed! got bad=%v lbl=%s", bad, lbl)
	} else {
		t.Logf("Caught disguised PE: %s", lbl)
	}

	// 7. Real Ventoy demo flashdisk check (read-only) -> MUST catch stuxnet_demo.py + autorun.inf + bat!
	if _, err := os.Stat("/run/media/stevenjr/Ventoy/demo_stuxnet_kelompok3/stuxnet_demo.py"); err == nil {
		hits := scanSuspiciousFiles("/run/media/stevenjr/Ventoy")
		if len(hits) == 0 {
			t.Fatalf("Ventoy demo flashdisk returned 0 threats!")
		}
		t.Logf("Ventoy real scan caught %d threats:", len(hits))
		for _, h := range hits {
			t.Logf("  - %s", h)
		}
	}
}

func TestAlertDeduplication(t *testing.T) {
	mu.Lock()
	recentAlertTime = map[string]time.Time{}
	mu.Unlock()

	if !claimAlertSlot("VOL-1234ABCD", `E:\`, 20*time.Second) {
		t.Fatal("first plug-in alert should be allowed")
	}
	// Same serial immediately -> MUST be blocked
	if claimAlertSlot("VOL-1234ABCD", `E:\`, 20*time.Second) {
		t.Fatal("duplicate same-serial alert was NOT blocked!")
	}
	// Different serial (e.g. Get-Disk hardware serial resolving 1.5s after fallback VOL-*) on SAME drive E:\ -> MUST be blocked!
	if claimAlertSlot("4C530001020304", `E:\`, 20*time.Second) {
		t.Fatal("duplicate serial-handoff on same mount E:\\ was NOT blocked!")
	}
	// Different drive F:\ with different serial -> allowed
	if !claimAlertSlot("OTHER-USB-9999", `F:\`, 20*time.Second) {
		t.Fatal("distinct USB drive should be allowed")
	}
}

func TestBMPToJPEGConversion(t *testing.T) {
	// Synthesize a valid 160x120 24-bit BI_RGB BMP buffer
	w, h := 160, 120
	stride := ((w*3 + 3) / 4) * 4
	pixSize := stride * h
	buf := make([]byte, 54+pixSize)
	buf[0], buf[1] = 'B', 'M'
	binary.LittleEndian.PutUint32(buf[2:6], uint32(len(buf)))
	binary.LittleEndian.PutUint32(buf[10:14], 54)
	binary.LittleEndian.PutUint32(buf[14:18], 40)
	binary.LittleEndian.PutUint32(buf[18:22], uint32(w))
	binary.LittleEndian.PutUint32(buf[22:26], uint32(h))
	binary.LittleEndian.PutUint16(buf[26:28], 1)
	binary.LittleEndian.PutUint16(buf[28:30], 24)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			off := 54 + y*stride + x*3
			buf[off] = byte((x * 2) % 255)
			buf[off+1] = byte((y * 2) % 255)
			buf[off+2] = byte(((x + y) * 3) % 255)
		}
	}
	jpg, err := encodeBMPToJPEG(buf, 85)
	if err != nil {
		t.Fatalf("encodeBMPToJPEG failed: %v", err)
	}
	if !isValidJPEG(jpg) {
		t.Fatalf("output is not valid JPEG (%d bytes)", len(jpg))
	}
	t.Logf("Pure-Go BMP->JPEG produced valid JPEG (%d bytes)", len(jpg))
}
