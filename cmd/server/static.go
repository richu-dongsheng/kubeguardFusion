package main

import (
	"net/http"
	"os"
	"path"
	"strings"
)

func withStaticUI(api http.Handler, distDir string) http.Handler {
	if api == nil {
		api = http.NotFoundHandler()
	}
	index, err := os.Stat(distDir + string(os.PathSeparator) + "index.html")
	if err != nil || index.IsDir() {
		return api
	}

	root := http.Dir(distDir)
	files := http.FileServer(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath := path.Clean("/" + r.URL.Path)
		if (r.Method != http.MethodGet && r.Method != http.MethodHead) || requestPath == "/api" ||
			strings.HasPrefix(requestPath, "/api/") || strings.HasPrefix(requestPath, "/archive/api/") ||
			requestPath == "/health" || strings.HasPrefix(requestPath, "/health/") {
			api.ServeHTTP(w, r)
			return
		}

		name := strings.TrimPrefix(requestPath, "/")
		if name == "" || name == "." {
			name = "index.html"
		}
		file, openErr := root.Open(name)
		if openErr == nil {
			info, statErr := file.Stat()
			_ = file.Close()
			if statErr == nil && !info.IsDir() {
				files.ServeHTTP(w, r)
				return
			}
		}

		if path.Ext(name) != "" || !strings.Contains(r.Header.Get("Accept"), "text/html") {
			http.NotFound(w, r)
			return
		}
		indexRequest := r.Clone(r.Context())
		urlCopy := *r.URL
		urlCopy.Path = "/"
		urlCopy.RawPath = ""
		indexRequest.URL = &urlCopy
		files.ServeHTTP(w, indexRequest)
	})
}
