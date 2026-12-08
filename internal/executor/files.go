package executor

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"aethermesh/internal/protocol"
)

const (
	defaultReadMaxBytes = 2 * 1024 * 1024  // 2MB
	hardReadMaxBytes    = 32 * 1024 * 1024 // 32MB
)

// FileRead reads a file and returns its base64-encoded payload.
func (e *Engine) FileRead(req protocol.FileReadRequest) (protocol.FileReadResponse, error) {
	if req.Path == "" || indexByte(req.Path, 0) >= 0 {
		return protocol.FileReadResponse{}, errors.New("valid path is required")
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultReadMaxBytes
	}
	if maxBytes > hardReadMaxBytes {
		maxBytes = hardReadMaxBytes
	}

	info, err := os.Stat(req.Path)
	if err != nil {
		return protocol.FileReadResponse{}, fmt.Errorf("stat %s: %w", req.Path, err)
	}
	if info.IsDir() {
		return protocol.FileReadResponse{}, fmt.Errorf("%s is a directory", req.Path)
	}

	f, err := os.Open(req.Path)
	if err != nil {
		return protocol.FileReadResponse{}, fmt.Errorf("open %s: %w", req.Path, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return protocol.FileReadResponse{}, fmt.Errorf("read %s: %w", req.Path, err)
	}

	truncated := false
	if len(data) > maxBytes {
		data = data[:maxBytes]
		truncated = true
	}

	return protocol.FileReadResponse{
		Path:          req.Path,
		Size:          info.Size(),
		Truncated:     truncated,
		ContentBase64: base64.StdEncoding.EncodeToString(data),
	}, nil
}

// FileWrite decodes base64 content and writes it to disk.
func (e *Engine) FileWrite(req protocol.FileWriteRequest) (protocol.FileWriteResponse, error) {
	if req.Path == "" || indexByte(req.Path, 0) >= 0 {
		return protocol.FileWriteResponse{}, errors.New("valid path is required")
	}
	raw, err := base64.StdEncoding.DecodeString(req.ContentBase64)
	if err != nil {
		return protocol.FileWriteResponse{}, fmt.Errorf("decode content_base64: %w", err)
	}
	if req.CreateDirs {
		if err := os.MkdirAll(filepath.Dir(req.Path), 0o755); err != nil {
			return protocol.FileWriteResponse{}, fmt.Errorf("create parent dirs: %w", err)
		}
	}
	if req.Append {
		f, err := os.OpenFile(req.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return protocol.FileWriteResponse{}, fmt.Errorf("open append %s: %w", req.Path, err)
		}
		_, werr := f.Write(raw)
		cerr := f.Close()
		if werr != nil {
			return protocol.FileWriteResponse{}, fmt.Errorf("append %s: %w", req.Path, werr)
		}
		if cerr != nil {
			return protocol.FileWriteResponse{}, fmt.Errorf("close %s: %w", req.Path, cerr)
		}
	} else {
		if err := os.WriteFile(req.Path, raw, 0o644); err != nil {
			return protocol.FileWriteResponse{}, fmt.Errorf("write %s: %w", req.Path, err)
		}
	}
	return protocol.FileWriteResponse{
		Path:         req.Path,
		BytesWritten: len(raw),
	}, nil
}

// FileList lists files and subdirectories under req.Path.
func (e *Engine) FileList(req protocol.FileListRequest) (protocol.FileListResponse, error) {
	if indexByte(req.Path, 0) >= 0 {
		return protocol.FileListResponse{}, errors.New("invalid path")
	}
	target := req.Path
	if target == "" {
		var err error
		target, err = os.Getwd()
		if err != nil {
			return protocol.FileListResponse{}, err
		}
	}
	dirEntries, err := os.ReadDir(target)
	if err != nil {
		return protocol.FileListResponse{}, fmt.Errorf("read dir %s: %w", target, err)
	}
	entries := make([]protocol.FileEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		info, err := de.Info()
		if err != nil {
			continue
		}
		entries = append(entries, protocol.FileEntry{
			Name:    de.Name(),
			IsDir:   de.IsDir(),
			Size:    info.Size(),
			ModTime: info.ModTime().Format(time.RFC3339),
		})
	}
	return protocol.FileListResponse{
		Path:    target,
		Entries: entries,
	}, nil
}
