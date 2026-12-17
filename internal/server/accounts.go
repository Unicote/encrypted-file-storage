package server

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"crypto-project/internal/api"
)

const passwordIterations = 600_000

type account struct {
	Salt []byte `json:"salt"`
	Hash []byte `json:"hash"`
}

func readCredentials(w http.ResponseWriter, r *http.Request) (api.Credentials, bool) {
	var credentials api.Credentials
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	if err := decoder.Decode(&credentials); err != nil || decoder.Decode(new(any)) != io.EOF {
		fail(w, http.StatusBadRequest, "expected JSON with login and password")
		return credentials, false
	}
	if !loginPattern.MatchString(credentials.Login) || len(credentials.Password) == 0 || len(credentials.Password) > 1024 {
		fail(w, http.StatusBadRequest, "login must contain 3–64 ASCII letters, digits, hyphens, or underscores and start with a letter or digit. Password must contain 1–1024 bytes")
		return credentials, false
	}
	credentials.Login = strings.ToLower(credentials.Login)
	return credentials, true
}

func (server *Server) register(w http.ResponseWriter, r *http.Request) {
	credentials, ok := readCredentials(w, r)
	if !ok {
		return
	}
	var salt [16]byte
	rand.Read(salt[:])
	hash, err := pbkdf2.Key(sha256.New, credentials.Password, salt[:], passwordIterations, sha256.Size)
	if err != nil {
		storageError(w)
		return
	}
	if err := server.root.Mkdir(filepath.Join("files", credentials.Login), 0700); err != nil && !errors.Is(err, os.ErrExist) {
		storageError(w)
		return
	}
	result, err := server.db.ExecContext(r.Context(),
		"INSERT INTO accounts (login, salt, hash) VALUES (?, ?, ?) ON CONFLICT(login) DO NOTHING",
		credentials.Login, salt[:], hash)
	if err != nil {
		storageError(w)
		return
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		storageError(w)
		return
	}
	if inserted == 0 {
		fail(w, http.StatusConflict, "login is already taken")
	} else {
		w.WriteHeader(http.StatusCreated)
	}
}

func (server *Server) login(w http.ResponseWriter, r *http.Request) {
	credentials, ok := readCredentials(w, r)
	if !ok {
		return
	}
	var stored account
	err := server.db.QueryRowContext(r.Context(), "SELECT salt, hash FROM accounts WHERE login = ?", credentials.Login).Scan(&stored.Salt, &stored.Hash)
	if errors.Is(err, sql.ErrNoRows) {
		stored.Salt = make([]byte, 16)
		stored.Hash = make([]byte, sha256.Size)
	} else if err != nil {
		storageError(w)
		return
	}
	hash, hashErr := pbkdf2.Key(sha256.New, credentials.Password, stored.Salt, passwordIterations, sha256.Size)
	if hashErr != nil {
		storageError(w)
		return
	}
	if subtle.ConstantTimeCompare(hash, stored.Hash) != 1 || err != nil {
		fail(w, http.StatusUnauthorized, "invalid login or password")
		return
	}

	token := newToken()
	now := time.Now()
	server.mu.Lock()
	for id, active := range server.sessions {
		if !now.Before(active.expires) {
			delete(server.sessions, id)
		}
	}
	server.sessions[sha256.Sum256([]byte(token))] = session{login: credentials.Login, expires: now.Add(12 * time.Hour)}
	server.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.Session{Token: token})
}
