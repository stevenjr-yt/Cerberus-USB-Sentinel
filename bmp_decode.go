package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
)

func isValidJPEG(b []byte) bool {
	return len(b) >= 1500 && b[0] == 0xFF && b[1] == 0xD8
}

// Pure-Go uncompressed Windows DIB/BMP (24-bit or 32-bit BI_RGB) to JPEG converter.
// Used by the Win32 avicap32.dll webcam fallback with zero external dependencies.
func encodeBMPToJPEG(bmpData []byte, quality int) ([]byte, error) {
	if len(bmpData) < 54 || bmpData[0] != 'B' || bmpData[1] != 'M' {
		return nil, fmt.Errorf("invalid BMP header")
	}
	pixelOffset := int(binary.LittleEndian.Uint32(bmpData[10:14]))
	dibSize := int(binary.LittleEndian.Uint32(bmpData[14:18]))
	if dibSize < 40 || pixelOffset < 54 || pixelOffset >= len(bmpData) {
		return nil, fmt.Errorf("unsupported DIB header")
	}
	width := int(int32(binary.LittleEndian.Uint32(bmpData[18:22])))
	rawHeight := int(int32(binary.LittleEndian.Uint32(bmpData[22:26])))
	bpp := int(binary.LittleEndian.Uint16(bmpData[28:30]))
	compression := binary.LittleEndian.Uint32(bmpData[30:34])

	topDown := false
	height := rawHeight
	if height < 0 {
		topDown = true
		height = -height
	}
	if width <= 0 || height <= 0 || width > 4096 || height > 4096 {
		return nil, fmt.Errorf("invalid BMP dimensions %dx%d", width, height)
	}
	if compression != 0 || (bpp != 24 && bpp != 32) {
		return nil, fmt.Errorf("unsupported BMP format bpp=%d comp=%d", bpp, compression)
	}

	bytesPerPixel := bpp / 8
	rowStride := ((width*bytesPerPixel + 3) / 4) * 4
	if pixelOffset+rowStride*height > len(bmpData) {
		return nil, fmt.Errorf("truncated BMP pixel buffer")
	}

	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		srcY := y
		if !topDown {
			srcY = height - 1 - y
		}
		rowStart := pixelOffset + srcY*rowStride
		for x := 0; x < width; x++ {
			off := rowStart + x*bytesPerPixel
			b := bmpData[off]
			g := bmpData[off+1]
			r := bmpData[off+2]
			img.SetRGBA(x, y, color.RGBA{R: r, G: g, B: b, A: 255})
		}
	}

	if quality <= 0 || quality > 100 {
		quality = 82
	}
	var out bytes.Buffer
	if err := jpeg.Encode(&out, img, &jpeg.Options{Quality: quality}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
