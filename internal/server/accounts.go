package server

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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
	temporary := filepath.Join("accounts", temporaryPrefix+newToken())
	file, err := server.root.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		storageError(w)
		return
	}
	defer server.root.Remove(temporary)
	writeErr := json.NewEncoder(file).Encode(account{Salt: salt[:], Hash: hash})
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		storageError(w)
		return
	}
	target := filepath.Join("accounts", credentials.Login+".json")
	if err := server.root.Link(temporary, target); errors.Is(err, os.ErrExist) {
		fail(w, http.StatusConflict, "login is already taken")
	} else if err != nil {
		storageError(w)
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
	data, err := server.root.ReadFile(filepath.Join("accounts", credentials.Login+".json"))
	if errors.Is(err, os.ErrNotExist) {
		stored.Salt = make([]byte, 16)
		stored.Hash = make([]byte, sha256.Size)
	} else if err != nil || json.Unmarshal(data, &stored) != nil {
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
