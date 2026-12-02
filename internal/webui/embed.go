package webui

import (
	"embed"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
)

//go:embed assets/*
var rawFS embed.FS

var assetsFS = mustSubFS()

func mustSubFS() fs.FS {
	sub, err := fs.Sub(rawFS, "assets")
	if err != nil {
		panic(err)
	}
	return sub
}

// FS returns an fs.FS rooted at the embedded webui assets directory.
func FS() fs.FS {
	return assetsFS
}

func cleanAssetPath(name string) (string, error) {
	if strings.ContainsRune(name, '\x00') || strings.ContainsRune(name, '\\') {
		return "", fs.ErrInvalid
	}
	trimmed := strings.TrimLeft(name, "/")
	if trimmed == "" || trimmed == "." {
		return "", fs.ErrInvalid
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", fs.ErrInvalid
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || !fs.ValidPath(cleaned) {
		return "", fs.ErrInvalid
	}
	return cleaned, nil
}

// ReadFile reads an embedded asset from assets/ after stripping leading slashes
// and rejecting any path traversal attempts.
func ReadFile(name string) ([]byte, error) {
	cleaned, err := cleanAssetPath(name)
	if err != nil {
		return nil, err
	}
	return rawFS.ReadFile("assets/" + cleaned)
}

func contentTypeForPath(assetPath string) string {
	ext := strings.ToLower(path.Ext(assetPath))
	switch ext {
	case ".html", ".htm":
		return "text/html; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".js", ".mjs":
		return "application/javascript; charset=utf-8"
	case ".json", ".map":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".webp":
		return "image/webp"
	case ".ico":
		return "image/x-icon"
	case ".woff2":
		return "font/woff2"
	case ".woff":
		return "font/woff"
	case ".ttf":
		return "font/ttf"
	case ".txt":
		return "text/plain; charset=utf-8"
	default:
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
		return "application/octet-stream"
	}
}

// ServeAsset serves an embedded static asset for r.URL.Path, falling back to
// index.html for "/" or an empty path. It returns false without writing to w if
// the requested asset does not exist or the path is invalid.
func ServeAsset(w http.ResponseWriter, r *http.Request) bool {
	if w == nil || r == nil {
		return false
	}
	if r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	reqPath := ""
	if r.URL != nil {
		reqPath = r.URL.Path
	}
	if reqPath == "" || reqPath == "/" {
		reqPath = "index.html"
	}
	cleaned, err := cleanAssetPath(reqPath)
	if err != nil {
		return false
	}
	data, err := rawFS.ReadFile("assets/" + cleaned)
	if err != nil {
		return false
	}
	w.Header().Set("Content-Type", contentTypeForPath(cleaned))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
	return true
}
