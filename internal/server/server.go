package server

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"crypto-project/internal/api"
)

const temporaryPrefix = ".upload-"

var loginPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{2,63}$`)

type session struct {
	login   string
	expires time.Time
}

type Server struct {
	root     *os.Root
	db       *sql.DB
	mu       sync.Mutex
	sessions map[[sha256.Size]byte]session
}

func New(dataDir string) (*Server, error) {
	if err := os.MkdirAll(filepath.Join(dataDir, "files"), 0700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	db, err := openAccounts(dataDir, root)
	if err != nil {
		root.Close()
		return nil, err
	}
	return &Server{root: root, db: db, sessions: make(map[[sha256.Size]byte]session)}, nil
}

func (server *Server) Close() error {
	return errors.Join(server.db.Close(), server.root.Close())
}

func (server *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /register", server.register)
	mux.HandleFunc("POST /login", server.login)
	mux.HandleFunc("GET /files", server.authorize(server.list))
	mux.HandleFunc("PUT /files/{name}", server.authorize(server.upload))
	mux.HandleFunc("GET /files/{name}", server.authorize(server.download))
	mux.HandleFunc("DELETE /files/{name}", server.authorize(server.delete))
	return mux
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, api.Error{Message: message})
}

func storageError(w http.ResponseWriter) {
	fail(w, http.StatusInternalServerError, "server storage error")
}

func newToken() string {
	var secret [32]byte
	rand.Read(secret[:])
	return hex.EncodeToString(secret[:])
}

func (server *Server) authorize(handler func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || len(token) != 64 {
			fail(w, http.StatusUnauthorized, "a valid token is required")
			return
		}
		server.mu.Lock()
		active, ok := server.sessions[sha256.Sum256([]byte(token))]
		server.mu.Unlock()
		if !ok || !time.Now().Before(active.expires) {
			fail(w, http.StatusUnauthorized, "a valid token is required")
			return
		}
		handler(w, r, active.login)
	}
}

func validName(name string) bool {
	return name != "" && len(name) <= 240 && name != "." && name != ".." &&
		!strings.ContainsAny(name, "/\\:") && !strings.HasPrefix(name, temporaryPrefix) &&
		strings.IndexFunc(name, unicode.IsControl) == -1
}

func userFile(w http.ResponseWriter, r *http.Request, login string) (string, bool) {
	name := r.PathValue("name")
	if !validName(name) {
		fail(w, http.StatusBadRequest, "invalid file name")
		return "", false
	}
	return filepath.Join("files", login, name), true
}

func (server *Server) list(w http.ResponseWriter, r *http.Request, login string) {
	folder := filepath.Join("files", login)
	entries, err := fs.ReadDir(server.root.FS(), folder)
	if err != nil {
		storageError(w)
		return
	}
	files := make([]api.File, 0, len(entries))
	for _, entry := range entries {
		if !validName(entry.Name()) || !entry.Type().IsRegular() {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			storageError(w)
			return
		}
		files = append(files, api.File{Path: "/" + entry.Name(), Size: info.Size()})
	}
	writeJSON(w, http.StatusOK, files)
}

func (server *Server) upload(w http.ResponseWriter, r *http.Request, login string) {
	target, ok := userFile(w, r, login)
	if !ok {
		return
	}
	body := http.MaxBytesReader(w, r.Body, api.MaxEncryptedSize)
	defer body.Close()

	temporary := filepath.Join(filepath.Dir(target), temporaryPrefix+newToken())
	file, err := server.root.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		storageError(w)
		return
	}
	defer server.root.Remove(temporary)
	written, err := io.Copy(file, body)
	closeErr := file.Close()
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		fail(w, http.StatusRequestEntityTooLarge, "file exceeds the size limit")
		return
	case err != nil || closeErr != nil:
		storageError(w)
		return
	case written == 0:
		fail(w, http.StatusBadRequest, "encrypted file is missing")
		return
	}
	if err := server.root.Link(temporary, target); errors.Is(err, os.ErrExist) {
		fail(w, http.StatusConflict, "a file with this name already exists")
		return
	} else if err != nil {
		storageError(w)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (server *Server) download(w http.ResponseWriter, r *http.Request, login string) {
	target, ok := userFile(w, r, login)
	if !ok {
		return
	}
	file, err := server.root.Open(target)
	if errors.Is(err, os.ErrNotExist) {
		fail(w, http.StatusNotFound, "file not found")
		return
	}
	if err != nil {
		storageError(w)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		storageError(w)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, r.PathValue("name"), info.ModTime(), file)
}

func (server *Server) delete(w http.ResponseWriter, r *http.Request, login string) {
	target, ok := userFile(w, r, login)
	if !ok {
		return
	}
	if err := server.root.Remove(target); errors.Is(err, os.ErrNotExist) {
		fail(w, http.StatusNotFound, "file not found")
		return
	} else if err != nil {
		storageError(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
