package main

import (
	"image"
	"image/png"
	"io"
)

func encodeQRImportTestPNG(w io.Writer, img image.Image) error { return png.Encode(w, img) }
