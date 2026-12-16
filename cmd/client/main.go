package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"crypto-project/internal/api"
	"crypto-project/internal/filecrypt"
)

type client struct {
	baseURL string
	token   string
	http    *http.Client
}

type response struct {
	body []byte
	err  error
}

const usage = `Usage: client [-server URL] command [arguments]

  register LOGIN
  login LOGIN
  list
  upload [-mode MODE] [-padding PADDING] rc5|serpent LOCAL_FILE [SERVER_NAME]
  download SERVER_NAME LOCAL_FILE
  delete SERVER_NAME

CRYPTO_PASSWORD — password for register and login.
CRYPTO_TOKEN    — token for file operations.
CRYPTO_KEY      — key for upload and download, 16, 24, or 32 bytes in hex.
Modes: ECB, CBC, PCBC, CFB, OFB, CTR, RD (default: CBC).
Padding: Zeros, ANSIX923, PKCS7, ISO10126 (default: PKCS7).
`

func main() {
	address := flag.String("server", "http://127.0.0.1:8080", "server address")
	flag.Usage = func() {
		fmt.Fprint(flag.CommandLine.Output(), usage)
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*address, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(address string, args []string) error {
	baseURL, err := url.Parse(address)
	if err != nil || baseURL.Hostname() == "" || baseURL.User != nil ||
		(baseURL.Path != "" && baseURL.Path != "/") || baseURL.ForceQuery ||
		baseURL.RawQuery != "" || baseURL.Fragment != "" {
		return errors.New("specify a server address such as http://127.0.0.1:8080 or https://server-name")
	}
	host := baseURL.Hostname()
	if baseURL.Scheme != "https" && !(baseURL.Scheme == "http" && (host == "localhost" || net.ParseIP(host).IsLoopback())) {
		return errors.New("HTTPS is required for non-loopback connections")
	}
	remote := client{
		baseURL: strings.TrimSuffix(baseURL.String(), "/"),
		token:   os.Getenv("CRYPTO_TOKEN"),
		http: &http.Client{
			Timeout: 2 * time.Minute,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch args[0] {
	case "register", "login":
		if len(args) != 2 {
			return fmt.Errorf("usage: client %s LOGIN", args[0])
		}
		password := os.Getenv("CRYPTO_PASSWORD")
		if password == "" {
			return errors.New("set CRYPTO_PASSWORD")
		}
		body, err := json.Marshal(api.Credentials{Login: args[1], Password: password})
		if err != nil {
			return err
		}
		data, err := awaitResponse(ctx, remote.request(ctx, http.MethodPost, "/"+args[0], "application/json", body))
		if err != nil {
			return err
		}
		if args[0] == "register" {
			fmt.Println("User registered.")
			return nil
		}
		var session api.Session
		if err := json.Unmarshal(data, &session); err != nil {
			return err
		}
		if session.Token == "" {
			return errors.New("server did not return a token")
		}
		fmt.Println(session.Token)
	case "list":
		if len(args) != 1 {
			return errors.New("usage: client list")
		}
		data, err := awaitResponse(ctx, remote.request(ctx, http.MethodGet, "/files", "", nil))
		if err != nil {
			return err
		}
		var files []api.File
		if err := json.Unmarshal(data, &files); err != nil {
			return err
		}
		if len(files) == 0 {
			fmt.Println("No files.")
		}
		for _, file := range files {
			fmt.Printf("%s\t%d bytes\n", file.Path, file.Size)
		}
	case "upload":
		flags := flag.NewFlagSet("upload", flag.ContinueOnError)
		mode := flags.String("mode", "CBC", "encryption mode: ECB, CBC, PCBC, CFB, OFB, CTR, or RD")
		padding := flags.String("padding", "PKCS7", "padding: Zeros, ANSIX923, PKCS7, or ISO10126")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		uploadArgs := flags.Args()
		if len(uploadArgs) != 2 && len(uploadArgs) != 3 {
			return errors.New("usage: client upload [-mode MODE] [-padding PADDING] rc5|serpent LOCAL_FILE [SERVER_NAME]")
		}
		name := filepath.Base(uploadArgs[1])
		if len(uploadArgs) == 3 {
			name = uploadArgs[2]
		}
		return remote.upload(ctx, uploadArgs[0], uploadArgs[1], name, *mode, *padding)
	case "download":
		if len(args) != 3 {
			return errors.New("usage: client download SERVER_NAME LOCAL_FILE")
		}
		return remote.download(ctx, args[1], args[2])
	case "delete":
		if len(args) != 2 {
			return errors.New("usage: client delete SERVER_NAME")
		}
		if _, err := awaitResponse(ctx, remote.request(ctx, http.MethodDelete, filePath(args[1]), "", nil)); err != nil {
			return err
		}
		fmt.Println("File deleted.")
	default:
		return fmt.Errorf("unknown command %q. Run client -help for available commands", args[0])
	}
	return nil
}

func readKey() ([]byte, error) {
	key, err := hex.DecodeString(os.Getenv("CRYPTO_KEY"))
	if err != nil {
		return nil, fmt.Errorf("invalid CRYPTO_KEY format: %w", err)
	}
	return key, filecrypt.ValidateKey(key)
}

func filePath(name string) string {
	return "/files/" + url.PathEscape(strings.TrimPrefix(name, "/"))
}

func (client client) upload(ctx context.Context, algorithmName, source, name, modeName, paddingName string) error {
	algorithm, err := filecrypt.ParseAlgorithm(algorithmName)
	if err != nil {
		return err
	}
	mode, err := filecrypt.ParseMode(modeName)
	if err != nil {
		return err
	}
	padding, err := filecrypt.ParsePadding(paddingName)
	if err != nil {
		return err
	}
	key, err := readKey()
	if err != nil {
		return err
	}
	file, err := os.Open(source)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("path must point to a regular file")
	}
	plaintext, err := readLimited(file, api.MaxPlaintextSize)
	if err != nil {
		return err
	}
	encrypted, err := filecrypt.Encrypt(plaintext, key, algorithm, mode, padding)
	if err != nil {
		return err
	}
	if _, err := awaitResponse(ctx, client.request(ctx, http.MethodPut, filePath(name), "application/octet-stream", encrypted)); err != nil {
		return err
	}
	fmt.Println("File uploaded.")
	return nil
}

func (client client) download(ctx context.Context, name, target string) error {
	key, err := readKey()
	if err != nil {
		return err
	}
	data, err := awaitResponse(ctx, client.request(ctx, http.MethodGet, filePath(name), "", nil))
	if err != nil {
		return err
	}
	plaintext, err := filecrypt.Decrypt(data, key)
	if err != nil {
		return err
	}

	file, err := os.CreateTemp(filepath.Dir(target), ".crypto-download-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(plaintext)
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	if err := os.Link(file.Name(), target); err != nil {
		return err
	}
	fmt.Println("File decrypted and saved.")
	return nil
}

func readLimited(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("data exceeds the size limit")
	}
	return data, nil
}

func (client client) request(ctx context.Context, method, path, contentType string, body []byte) <-chan response {
	result := make(chan response, 1)
	go func() {
		defer close(result)
		data, err := client.exchange(ctx, method, path, contentType, body)
		result <- response{body: data, err: err}
	}()
	return result
}

func awaitResponse(ctx context.Context, result <-chan response) ([]byte, error) {
	select {
	case reply := <-result:
		return reply.body, reply.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (client client) exchange(ctx context.Context, method, path, contentType string, body []byte) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, method, client.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if path == "/files" || strings.HasPrefix(path, "/files/") {
		if client.token == "" {
			return nil, errors.New("obtain a token with login and set CRYPTO_TOKEN")
		}
		request.Header.Set("Authorization", "Bearer "+client.token)
	}

	reply, err := client.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer reply.Body.Close()
	if reply.StatusCode >= 200 && reply.StatusCode < 300 {
		return readLimited(reply.Body, api.MaxEncryptedSize)
	}
	var apiError api.Error
	if err := json.NewDecoder(io.LimitReader(reply.Body, 4096)).Decode(&apiError); err == nil && apiError.Message != "" {
		return nil, fmt.Errorf("%s (HTTP %d)", apiError.Message, reply.StatusCode)
	}
	return nil, fmt.Errorf("server returned HTTP %d", reply.StatusCode)
}
