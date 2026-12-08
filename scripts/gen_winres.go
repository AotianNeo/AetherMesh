//go:build ignore

// gen_winres.go generates multi-resolution Windows .ico assets, a 32x32 tray PNG,
// and standard PE/COFF x86-64 .syso resource files (RT_GROUP_ICON + RT_ICON + RT_MANIFEST
// with PerMonitorV2 DPI awareness) for cmd/aethermesh-gui and cmd/aethermesh-setup,
// with zero external toolchain dependencies.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"sort"
)

func main() {
	root, err := os.Getwd()
	if err != nil {
		fatal(err)
	}
	srcPath := filepath.Join(root, "assets", "icon-freeform.png")
	f, err := os.Open(srcPath)
	if err != nil {
		fatal(fmt.Errorf("open %s: %w", srcPath, err))
	}
	srcImg, err := png.Decode(f)
	_ = f.Close()
	if err != nil {
		fatal(fmt.Errorf("decode %s: %w", srcPath, err))
	}

	// Render crisp multi-resolution frames using area-averaged downsampling.
	img16 := downsampleArea(srcImg, 16, 16)
	img32 := downsampleArea(srcImg, 32, 32)
	img48 := downsampleArea(srcImg, 48, 48)
	img256 := downsampleArea(srcImg, 256, 256)

	// Save 32x32 PNG for system tray icon embedding.
	var trayBuf bytes.Buffer
	if err := png.Encode(&trayBuf, img32); err != nil {
		fatal(err)
	}
	trayPngPath := filepath.Join(root, "cmd", "aethermesh-gui", "tray_icon_32.png")
	if err := os.WriteFile(trayPngPath, trayBuf.Bytes(), 0o644); err != nil {
		fatal(err)
	}

	// Build icon frames: BGRA DIB for 16/32/48 (universally supported by all Win32 APIs),
	// PNG for 256x256 (standard Vista+ HiDPI icon frame).
	var png256 bytes.Buffer
	if err := png.Encode(&png256, img256); err != nil {
		fatal(err)
	}
	frames := []iconFrame{
		{w: 16, h: 16, data: encodeIconDIB(img16)},
		{w: 32, h: 32, data: encodeIconDIB(img32)},
		{w: 48, h: 48, data: encodeIconDIB(img48)},
		{w: 256, h: 256, data: png256.Bytes()},
	}

	// Write standalone assets/aethermesh.ico.
	icoPath := filepath.Join(root, "assets", "aethermesh.ico")
	if err := os.WriteFile(icoPath, buildICOFile(frames), 0o644); err != nil {
		fatal(err)
	}

	guiManifest := buildManifest("AetherMesh.GUI", "AetherMesh Encrypted P2P Mesh Client", "requireAdministrator")
	setupManifest := buildManifest("AetherMesh.Setup", "AetherMesh Windows Installer", "requireAdministrator")

	guiSyso := filepath.Join(root, "cmd", "aethermesh-gui", "rsrc_windows_amd64.syso")
	if err := os.WriteFile(guiSyso, buildCOFFRsrcAMD64(frames, []byte(guiManifest)), 0o644); err != nil {
		fatal(err)
	}
	setupSyso := filepath.Join(root, "cmd", "aethermesh-setup", "rsrc_windows_amd64.syso")
	if err := os.WriteFile(setupSyso, buildCOFFRsrcAMD64(frames, []byte(setupManifest)), 0o644); err != nil {
		fatal(err)
	}

	fmt.Printf("Generated Windows resources:\n  %s\n  %s\n  %s\n  %s\n", trayPngPath, icoPath, guiSyso, setupSyso)
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "gen_winres error: %v\n", err)
	os.Exit(1)
}

// downsampleArea performs premultiplied-alpha box/area averaging for sharp icon downscaling.
func downsampleArea(src image.Image, dstW, dstH int) *image.NRGBA {
	sb := src.Bounds()
	srcW := sb.Dx()
	srcH := sb.Dy()
	dst := image.NewNRGBA(image.Rect(0, 0, dstW, dstH))

	scaleX := float64(srcW) / float64(dstW)
	scaleY := float64(srcH) / float64(dstH)

	for dy := 0; dy < dstH; dy++ {
		y0 := float64(dy) * scaleY
		y1 := float64(dy+1) * scaleY
		iy0 := int(math.Floor(y0))
		iy1 := int(math.Ceil(y1))
		if iy1 > srcH {
			iy1 = srcH
		}
		for dx := 0; dx < dstW; dx++ {
			x0 := float64(dx) * scaleX
			x1 := float64(dx+1) * scaleX
			ix0 := int(math.Floor(x0))
			ix1 := int(math.Ceil(x1))
			if ix1 > srcW {
				ix1 = srcW
			}
			var rSum, gSum, bSum, aSum, wSum float64
			for sy := iy0; sy < iy1; sy++ {
				wy := math.Min(float64(sy+1), y1) - math.Max(float64(sy), y0)
				if wy <= 0 {
					continue
				}
				for sx := ix0; sx < ix1; sx++ {
					wx := math.Min(float64(sx+1), x1) - math.Max(float64(sx), x0)
					if wx <= 0 {
						continue
					}
					w := wx * wy
					r16, g16, b16, a16 := src.At(sb.Min.X+sx, sb.Min.Y+sy).RGBA()
					// RGBA() already returns alpha-premultiplied 16-bit channels.
					rSum += (float64(r16) / 65535.0) * w
					gSum += (float64(g16) / 65535.0) * w
					bSum += (float64(b16) / 65535.0) * w
					aSum += (float64(a16) / 65535.0) * w
					wSum += w
				}
			}
			if wSum <= 0 || aSum <= 1e-6 {
				dst.SetNRGBA(dx, dy, color.NRGBA{0, 0, 0, 0})
				continue
			}
			a := aSum / wSum
			r := clampByte((rSum / aSum) * 255.0)
			g := clampByte((gSum / aSum) * 255.0)
			b := clampByte((bSum / aSum) * 255.0)
			dst.SetNRGBA(dx, dy, color.NRGBA{R: r, G: g, B: b, A: clampByte(a * 255.0)})
		}
	}
	return dst
}

func clampByte(v float64) byte {
	if v <= 0 {
		return 0
	}
	if v >= 255 {
		return 255
	}
	return byte(math.Round(v))
}

type iconFrame struct {
	w, h int
	data []byte
}

// encodeIconDIB encodes a 32-bit BGRA bottom-up DIB + 1-bit AND mask for Windows ICO/RT_ICON.
func encodeIconDIB(img *image.NRGBA) []byte {
	w := img.Bounds().Dx()
	h := img.Bounds().Dy()
	xorSize := w * h * 4
	andRow := ((w + 31) / 32) * 4
	andSize := andRow * h
	const hdrSize = 40

	buf := make([]byte, hdrSize+xorSize+andSize)
	binary.LittleEndian.PutUint32(buf[0:4], hdrSize)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(w))
	binary.LittleEndian.PutUint32(buf[8:12], uint32(h*2)) // ICO DIB height = 2 * h (XOR + AND)
	binary.LittleEndian.PutUint16(buf[12:14], 1)
	binary.LittleEndian.PutUint16(buf[14:16], 32)
	binary.LittleEndian.PutUint32(buf[20:24], uint32(xorSize+andSize))

	pix := buf[hdrSize : hdrSize+xorSize]
	andMask := buf[hdrSize+xorSize:]
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c := img.NRGBAAt(x, y)
			dstY := h - 1 - y
			off := (dstY*w + x) * 4
			pix[off+0] = c.B
			pix[off+1] = c.G
			pix[off+2] = c.R
			pix[off+3] = c.A
			if c.A < 16 {
				andMask[dstY*andRow+x/8] |= 1 << (7 - uint(x%8))
			}
		}
	}
	return buf
}

func icoDimByte(d int) byte {
	if d >= 256 {
		return 0
	}
	return byte(d)
}

func buildICOFile(frames []iconFrame) []byte {
	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1)) // ICON
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(frames)))

	offset := uint32(6 + 16*len(frames))
	for _, fr := range frames {
		out.WriteByte(icoDimByte(fr.w))
		out.WriteByte(icoDimByte(fr.h))
		out.WriteByte(0)
		out.WriteByte(0)
		_ = binary.Write(&out, binary.LittleEndian, uint16(1))
		_ = binary.Write(&out, binary.LittleEndian, uint16(32))
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(fr.data)))
		_ = binary.Write(&out, binary.LittleEndian, offset)
		offset += uint32(len(fr.data))
	}
	for _, fr := range frames {
		out.Write(fr.data)
	}
	return out.Bytes()
}

func buildGroupIconResource(frames []iconFrame) []byte {
	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(frames)))
	for i, fr := range frames {
		out.WriteByte(icoDimByte(fr.w))
		out.WriteByte(icoDimByte(fr.h))
		out.WriteByte(0)
		out.WriteByte(0)
		_ = binary.Write(&out, binary.LittleEndian, uint16(1))
		_ = binary.Write(&out, binary.LittleEndian, uint16(32))
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(fr.data)))
		_ = binary.Write(&out, binary.LittleEndian, uint16(i+1)) // RT_ICON resource ID
	}
	return out.Bytes()
}

func buildManifest(name, desc, execLevel string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.2.2.0" processorArchitecture="amd64" name="%s" type="win32"/>
  <description>%s</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="%s" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
      <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
      <supportedOS Id="{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}"/>
      <supportedOS Id="{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"/>
      <supportedOS Id="{e2011457-1546-43c5-a5fe-008deee3d3f0}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
`, name, desc, execLevel)
}

type resItem struct {
	resType uint32
	resID   uint32
	langID  uint32
	data    []byte
}

// buildCOFFRsrcAMD64 constructs a valid x86-64 COFF object file (.syso) containing a
// .rsrc section with RT_ICON (3), RT_GROUP_ICON (14), and RT_MANIFEST (24) entries.
func buildCOFFRsrcAMD64(frames []iconFrame, manifest []byte) []byte {
	const (
		rtIcon      = 3
		rtGroupIcon = 14
		rtManifest  = 24
		langENUS    = 0x0409
	)
	var items []resItem
	for i, fr := range frames {
		items = append(items, resItem{resType: rtIcon, resID: uint32(i + 1), langID: langENUS, data: fr.data})
	}
	items = append(items, resItem{resType: rtGroupIcon, resID: 1, langID: langENUS, data: buildGroupIconResource(frames)})
	items = append(items, resItem{resType: rtManifest, resID: 1, langID: langENUS, data: manifest})

	// Group by resType -> resID -> items (sorted ascending as required by PE spec).
	typeMap := make(map[uint32]map[uint32][]resItem)
	for _, it := range items {
		if typeMap[it.resType] == nil {
			typeMap[it.resType] = make(map[uint32][]resItem)
		}
		typeMap[it.resType][it.resID] = append(typeMap[it.resType][it.resID], it)
	}
	var types []uint32
	for t := range typeMap {
		types = append(types, t)
	}
	sort.Slice(types, func(i, j int) bool { return types[i] < types[j] })

	// Compute section layout offsets:
	// [Root Dir] [Type SubDirs...] [ID SubDirs...] [Data Entries...] [Raw Resource Payloads...]
	dirSize := func(n int) uint32 { return uint32(16 + 8*n) }
	cursor := dirSize(len(types))

	typeDirOff := make(map[uint32]uint32)
	idKeysByType := make(map[uint32][]uint32)
	for _, t := range types {
		typeDirOff[t] = cursor
		var ids []uint32
		for id := range typeMap[t] {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		idKeysByType[t] = ids
		cursor += dirSize(len(ids))
	}

	type idKey struct{ t, id uint32 }
	idDirOff := make(map[idKey]uint32)
	for _, t := range types {
		for _, id := range idKeysByType[t] {
			idDirOff[idKey{t, id}] = cursor
			cursor += dirSize(len(typeMap[t][id]))
		}
	}

	type dataPlan struct {
		entryOff uint32
		dataOff  uint32
		item     resItem
	}
	var plans []dataPlan
	dataEntryByKey := make(map[idKey][]uint32)
	for _, t := range types {
		for _, id := range idKeysByType[t] {
			list := typeMap[t][id]
			sort.Slice(list, func(i, j int) bool { return list[i].langID < list[j].langID })
			typeMap[t][id] = list
			for _, it := range list {
				entryOff := cursor
				cursor += 16 // sizeof(IMAGE_RESOURCE_DATA_ENTRY)
				dataEntryByKey[idKey{t, id}] = append(dataEntryByKey[idKey{t, id}], entryOff)
				plans = append(plans, dataPlan{entryOff: entryOff, item: it})
			}
		}
	}

	align4 := func(v uint32) uint32 { return (v + 3) &^ 3 }
	cursor = align4(cursor)
	for i := range plans {
		plans[i].dataOff = cursor
		cursor = align4(cursor + uint32(len(plans[i].item.data)))
	}

	rsrc := make([]byte, cursor)
	writeDirHdr := func(off uint32, numIDs uint16) {
		binary.LittleEndian.PutUint16(rsrc[off+14:off+16], numIDs)
	}
	writeDirEntry := func(off uint32, id, offset uint32) {
		binary.LittleEndian.PutUint32(rsrc[off:off+4], id)
		binary.LittleEndian.PutUint32(rsrc[off+4:off+8], offset)
	}

	const isSubDirBit = uint32(0x80000000)

	// Level 1: Root directory (Types)
	writeDirHdr(0, uint16(len(types)))
	for i, t := range types {
		writeDirEntry(16+uint32(i)*8, t, isSubDirBit|typeDirOff[t])
	}

	// Level 2: Type directories (Resource IDs)
	for _, t := range types {
		ids := idKeysByType[t]
		off := typeDirOff[t]
		writeDirHdr(off, uint16(len(ids)))
		for i, id := range ids {
			writeDirEntry(off+16+uint32(i)*8, id, isSubDirBit|idDirOff[idKey{t, id}])
		}
	}

	// Level 3: ID directories (Languages -> DataEntry)
	for _, t := range types {
		for _, id := range idKeysByType[t] {
			list := typeMap[t][id]
			entries := dataEntryByKey[idKey{t, id}]
			off := idDirOff[idKey{t, id}]
			writeDirHdr(off, uint16(len(list)))
			for i, it := range list {
				writeDirEntry(off+16+uint32(i)*8, it.langID, entries[i])
			}
		}
	}

	// Data entries & raw resource bytes + COFF relocations (IMAGE_REL_AMD64_ADDR32NB = 0x0003)
	type coffReloc struct {
		vaddr  uint32
		symIdx uint32
		rtype  uint16
	}
	var relocs []coffReloc
	for _, pl := range plans {
		binary.LittleEndian.PutUint32(rsrc[pl.entryOff+0:pl.entryOff+4], pl.dataOff)
		binary.LittleEndian.PutUint32(rsrc[pl.entryOff+4:pl.entryOff+8], uint32(len(pl.item.data)))
		copy(rsrc[pl.dataOff:], pl.item.data)
		relocs = append(relocs, coffReloc{
			vaddr:  pl.entryOff,
			symIdx: 0,
			rtype:  0x0003, // IMAGE_REL_AMD64_ADDR32NB
		})
	}

	// Assemble COFF object: FileHeader(20) + SectionHeader(40) + rsrc + Relocs(10*N) + SymTab(18) + StrTab(4)
	const (
		fileHdrSize = 20
		secHdrSize  = 40
	)
	rawDataPtr := uint32(fileHdrSize + secHdrSize)
	relocPtr := rawDataPtr + uint32(len(rsrc))
	symTabPtr := relocPtr + uint32(len(relocs)*10)

	var out bytes.Buffer
	// IMAGE_FILE_HEADER
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x8664)) // IMAGE_FILE_MACHINE_AMD64
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))      // NumberOfSections
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))      // TimeDateStamp
	_ = binary.Write(&out, binary.LittleEndian, symTabPtr)      // PointerToSymbolTable
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))      // NumberOfSymbols
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))      // SizeOfOptionalHeader
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x0004)) // Characteristics

	// IMAGE_SECTION_HEADER (.rsrc)
	var secName [8]byte
	copy(secName[:], ".rsrc")
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))           // VirtualSize
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))           // VirtualAddress
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(rsrc)))   // SizeOfRawData
	_ = binary.Write(&out, binary.LittleEndian, rawDataPtr)          // PointerToRawData
	_ = binary.Write(&out, binary.LittleEndian, relocPtr)            // PointerToRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))           // PointerToLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(relocs))) // NumberOfRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))           // NumberOfLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x40000040))  // INITIALIZED_DATA | MEM_READ

	// Section raw data
	out.Write(rsrc)

	// Relocations
	for _, rl := range relocs {
		_ = binary.Write(&out, binary.LittleEndian, rl.vaddr)
		_ = binary.Write(&out, binary.LittleEndian, rl.symIdx)
		_ = binary.Write(&out, binary.LittleEndian, rl.rtype)
	}

	// Symbol table (1 static symbol: .rsrc)
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // Value
	_ = binary.Write(&out, binary.LittleEndian, int16(1))  // SectionNumber (1-based)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0)) // Type
	out.WriteByte(3)                                       // StorageClass = IMAGE_SYM_CLASS_STATIC
	out.WriteByte(0)                                       // NumberOfAuxSymbols

	// String table (minimum 4-byte length header)
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))

	return out.Bytes()
}
