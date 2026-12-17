package server

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

func openAccounts(dataDir string, root *os.Root) (*sql.DB, error) {
	file, err := root.OpenFile("accounts.sqlite", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open accounts database: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	path, err := filepath.Abs(filepath.Join(dataDir, "accounts.sqlite"))
	if err != nil {
		return nil, err
	}
	dsn := (&url.URL{Scheme: "file", Path: filepath.ToSlash(path), RawQuery: "_pragma=busy_timeout%285000%29"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := initializeAccounts(db, root); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func initializeAccounts(db *sql.DB, root *os.Root) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("open accounts transaction: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS accounts (
		login TEXT PRIMARY KEY,
		salt BLOB NOT NULL,
		hash BLOB NOT NULL
	)`); err != nil {
		return fmt.Errorf("create accounts table: %w", err)
	}
	var version int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read accounts database version: %w", err)
	}
	if version > 1 {
		return fmt.Errorf("unsupported accounts database version %d", version)
	}
	if version == 0 {
		if err := importAccounts(tx, root); err != nil {
			return err
		}
		if _, err := tx.Exec("PRAGMA user_version = 1"); err != nil {
			return fmt.Errorf("set accounts database version: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit accounts database: %w", err)
	}
	return nil
}

func importAccounts(tx *sql.Tx, root *os.Root) error {
	entries, err := fs.ReadDir(root.FS(), "accounts")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read existing accounts: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, temporaryPrefix) || !strings.HasSuffix(name, ".json") {
			continue
		}
		login := strings.TrimSuffix(name, ".json")
		if !entry.Type().IsRegular() || !loginPattern.MatchString(login) || login != strings.ToLower(login) {
			return fmt.Errorf("invalid existing account file %q", name)
		}
		data, err := root.ReadFile(filepath.Join("accounts", name))
		if err != nil {
			return fmt.Errorf("read existing account %q: %w", login, err)
		}
		var stored account
		if err := json.Unmarshal(data, &stored); err != nil || len(stored.Salt) != 16 || len(stored.Hash) != sha256.Size {
			return fmt.Errorf("invalid existing account file %q", name)
		}
		if _, err := tx.Exec("INSERT INTO accounts (login, salt, hash) VALUES (?, ?, ?)", login, stored.Salt, stored.Hash); err != nil {
			return fmt.Errorf("import existing account %q: %w", login, err)
		}
	}
	return nil
}
