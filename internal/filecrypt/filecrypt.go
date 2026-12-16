package filecrypt

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"crypto-project/internal/api"

	"github.com/ariollex/crypto/algorithms/rc5"
	"github.com/ariollex/crypto/algorithms/serpent"
	"github.com/ariollex/crypto/cipher"
)

const (
	magic    = "CRYPT01"
	saltSize = 16
)

const (
	algorithmOffset = len(magic)
	modeOffset      = algorithmOffset + 1
	paddingOffset   = modeOffset + 1
	saltOffset      = paddingOffset + 1
	headerSize      = saltOffset + saltSize
)

type Algorithm byte

const (
	RC5 Algorithm = iota
	Serpent
)

var ErrInvalidFile = errors.New("corrupted file or invalid key")

func ParseAlgorithm(name string) (Algorithm, error) {
	switch strings.ToLower(name) {
	case "rc5":
		return RC5, nil
	case "serpent":
		return Serpent, nil
	default:
		return 0, fmt.Errorf("unknown algorithm %q; choose rc5 or serpent", name)
	}
}

func ParseMode(name string) (cipher.Mode, error) {
	switch strings.ToLower(name) {
	case "ecb":
		return cipher.ECB, nil
	case "cbc":
		return cipher.CBC, nil
	case "pcbc":
		return cipher.PCBC, nil
	case "cfb":
		return cipher.CFB, nil
	case "ofb":
		return cipher.OFB, nil
	case "ctr":
		return cipher.CTR, nil
	case "rd", "random-delta":
		return cipher.RandomDelta, nil
	default:
		return 0, fmt.Errorf("unknown mode %q; choose ECB, CBC, PCBC, CFB, OFB, CTR or RD", name)
	}
}

func ParsePadding(name string) (cipher.Padding, error) {
	switch strings.ToLower(name) {
	case "zeros":
		return cipher.Zeros, nil
	case "ansix923":
		return cipher.ANSIX923, nil
	case "pkcs7":
		return cipher.PKCS7, nil
	case "iso10126":
		return cipher.ISO10126, nil
	default:
		return 0, fmt.Errorf("unknown padding %q; choose Zeros, ANSIX923, PKCS7 or ISO10126", name)
	}
}

func ValidateKey(key []byte) error {
	switch len(key) {
	case 16, 24, 32:
		return nil
	default:
		return errors.New("key must contain 16, 24, or 32 bytes encoded as hexadecimal")
	}
}

func newBlock(algorithm Algorithm) (cipher.SymmetricAlgorithm, error) {
	switch algorithm {
	case RC5:
		return rc5.NewRC5(rc5.DefaultWordBits, rc5.DefaultRounds)
	case Serpent:
		return serpent.NewSerpent()
	default:
		return nil, ErrInvalidFile
	}
}

func deriveKey(key, header []byte, purpose string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(purpose))
	mac.Write(header)
	return mac.Sum(nil)
}

func tag(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func Encrypt(plaintext, key []byte, algorithm Algorithm, mode cipher.Mode, padding cipher.Padding) ([]byte, error) {
	if len(plaintext) > api.MaxPlaintextSize {
		return nil, errors.New("file exceeds the 32 MiB limit")
	}
	if err := ValidateKey(key); err != nil {
		return nil, err
	}

	header := make([]byte, headerSize)
	copy(header, magic)
	header[algorithmOffset] = byte(algorithm)
	header[modeOffset] = byte(mode)
	header[paddingOffset] = byte(padding)
	if _, err := rand.Read(header[saltOffset:]); err != nil {
		return nil, err
	}
	block, err := newBlock(algorithm)
	if err != nil {
		return nil, err
	}
	blockSize := block.BlockSize()
	if padding == cipher.Zeros {
		plaintext = append(bytes.Clone(plaintext), 0x80)
	}
	paddingSize := blockSize - len(plaintext)%blockSize
	data := make([]byte, len(header)+blockSize, len(header)+blockSize+len(plaintext)+paddingSize+sha256.Size)
	copy(data, header)
	iv := data[len(header) : len(header)+blockSize]
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	contextIV := iv
	if mode == cipher.ECB {
		contextIV = nil
	}
	context, err := cipher.NewContext(block, deriveKey(key, header, "encryption")[:len(key)], mode, padding, contextIV)
	if err != nil {
		return nil, err
	}
	result := <-context.Encrypt(plaintext)
	if result.Err != nil {
		return nil, result.Err
	}
	data = append(data, result.Data...)
	return append(data, tag(deriveKey(key, header, "authentication"), data)...), nil
}

func Decrypt(data, key []byte) ([]byte, error) {
	if err := ValidateKey(key); err != nil {
		return nil, err
	}
	if len(data) < headerSize+sha256.Size || len(data) > api.MaxEncryptedSize ||
		!bytes.Equal(data[:len(magic)], []byte(magic)) {
		return nil, ErrInvalidFile
	}

	content, signature := data[:len(data)-sha256.Size], data[len(data)-sha256.Size:]
	header := content[:headerSize]
	mode := cipher.Mode(header[modeOffset])
	padding := cipher.Padding(header[paddingOffset])
	if !hmac.Equal(signature, tag(deriveKey(key, header, "authentication"), content)) {
		return nil, ErrInvalidFile
	}
	block, err := newBlock(Algorithm(header[algorithmOffset]))
	if err != nil {
		return nil, err
	}
	blockSize := block.BlockSize()
	fields := content[headerSize:]
	if len(fields) < blockSize {
		return nil, ErrInvalidFile
	}

	iv, payload := fields[:blockSize], fields[blockSize:]
	if len(payload) == 0 || len(payload)%blockSize != 0 {
		return nil, ErrInvalidFile
	}
	contextIV := iv
	if mode == cipher.ECB {
		contextIV = nil
	}
	context, err := cipher.NewContext(block, deriveKey(key, header, "encryption")[:len(key)], mode, padding, contextIV)
	if err != nil {
		return nil, ErrInvalidFile
	}
	result := <-context.Decrypt(payload)
	if result.Err != nil {
		return nil, ErrInvalidFile
	}
	if padding == cipher.Zeros {
		if len(result.Data) == 0 || result.Data[len(result.Data)-1] != 0x80 {
			return nil, ErrInvalidFile
		}
		result.Data = result.Data[:len(result.Data)-1]
	}
	if len(result.Data) > api.MaxPlaintextSize {
		return nil, ErrInvalidFile
	}
	return result.Data, nil
}
