package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crypto-project/internal/api"
	"crypto-project/internal/filecrypt"
	fileserver "crypto-project/internal/server"
)

type handlerTransport struct {
	handler http.Handler
}

func (transport handlerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	transport.handler.ServeHTTP(recorder, request)
	return recorder.Result(), nil
}

func TestFileWorkflows(t *testing.T) {
	storage := t.TempDir()
	server, err := fileserver.New(storage)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	remote := client{
		baseURL: "http://localhost",
		http:    &http.Client{Transport: handlerTransport{server.Handler()}},
	}
	ctx := context.Background()
	authenticate := func(login string) client {
		t.Helper()
		credentials, err := json.Marshal(api.Credentials{Login: login, Password: "sample-password"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := remote.request(ctx, http.MethodPost, "/register", "application/json", credentials); err != nil {
			t.Fatal(err)
		}
		if _, err := remote.request(ctx, http.MethodPost, "/register", "application/json", credentials); err == nil || !strings.Contains(err.Error(), "409") {
			t.Fatalf("duplicate login: %v", err)
		}
		body, err := remote.request(ctx, http.MethodPost, "/login", "application/json", credentials)
		if err != nil {
			t.Fatal(err)
		}
		var session api.Session
		if err := json.Unmarshal(body, &session); err != nil {
			t.Fatal(err)
		}
		if len(session.Token) != 64 {
			t.Fatalf("unexpected token length: %d", len(session.Token))
		}
		user := remote
		user.token = session.Token
		return user
	}

	owner := authenticate("owner")
	other := authenticate("other")
	t.Setenv("CRYPTO_KEY", "00112233445566778899aabbccddeeff")
	for _, algorithm := range []string{"rc5", "serpent"} {
		t.Run(algorithm, func(t *testing.T) {
			directory := t.TempDir()
			source := filepath.Join(directory, "input.bin")
			target := filepath.Join(directory, "output.bin")
			name := "Файл " + algorithm + ".bin"
			plaintext := bytes.Repeat([]byte{25, 0, 3, 5, 6}, 20)
			if algorithm == "serpent" {
				plaintext = nil
			}
			if err := os.WriteFile(source, plaintext, 0600); err != nil {
				t.Fatal(err)
			}
			if err := owner.upload(ctx, algorithm, source, name, "CBC"); err != nil {
				t.Fatal(err)
			}
			encrypted, err := os.ReadFile(filepath.Join(storage, "files", "owner", name))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(encrypted, plaintext) {
				t.Fatal("server stored plaintext")
			}
			body, err := owner.request(ctx, http.MethodGet, "/files", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			var files []api.File
			if err := json.Unmarshal(body, &files); err != nil {
				t.Fatal(err)
			}
			if len(files) != 1 || files[0].Path != "/"+name || files[0].Size != int64(len(encrypted)) {
				t.Fatalf("unexpected file list: %+v", files)
			}
			for _, method := range []string{http.MethodGet, http.MethodDelete} {
				if _, err := other.request(ctx, method, filePath(name), "", nil); err == nil || !strings.Contains(err.Error(), "404") {
					t.Fatalf("cross-account %s: %v", method, err)
				}
			}
			t.Run("wrong key", func(t *testing.T) {
				t.Setenv("CRYPTO_KEY", "00112233445566778899aabbccddeeee")
				if err := owner.download(ctx, name, target); !errors.Is(err, filecrypt.ErrInvalidFile) {
					t.Fatalf("wrong key: %v", err)
				}
				if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("invalid download created a file: %v", err)
				}
			})
			if err := owner.download(ctx, name, target); err != nil {
				t.Fatal(err)
			}
			downloaded, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(downloaded, plaintext) {
				t.Fatal("downloaded file differs from source")
			}
			encrypted[len(encrypted)-1] ^= 1
			if err := os.WriteFile(filepath.Join(storage, "files", "owner", name), encrypted, 0600); err != nil {
				t.Fatal(err)
			}
			if err := owner.download(ctx, name, filepath.Join(directory, "tampered.bin")); !errors.Is(err, filecrypt.ErrInvalidFile) {
				t.Fatalf("tampered file: %v", err)
			}
			if _, err := owner.request(ctx, http.MethodDelete, filePath(name), "", nil); err != nil {
				t.Fatal(err)
			}
			if _, err := owner.request(ctx, http.MethodGet, filePath(name), "", nil); err == nil || !strings.Contains(err.Error(), "404") {
				t.Fatalf("download after deletion: %v", err)
			}
		})
	}
}

func TestRejectInvalidFileRequest(t *testing.T) {
	server, err := fileserver.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	request := httptest.NewRequest(http.MethodPut, "/files/test.bin", bytes.NewReader([]byte("data")))
	response, err := (handlerTransport{server.Handler()}).RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, response.Body)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("HTTP %d, want %d", response.StatusCode, http.StatusUnauthorized)
	}
}
