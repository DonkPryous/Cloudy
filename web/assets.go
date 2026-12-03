// Package web embeds the complete owner UI; it never downloads frontend assets.
package web

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed index.html app.js style.css
var assets embed.FS

func Handler() http.Handler { root, _ := fs.Sub(assets, "."); return http.FileServer(http.FS(root)) }
