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
	"github.com/ariollex/crypto/ciphermodes"
)

const (
	magic           = "CRYPT01"
	saltSize        = 16
	headerSize      = len(magic) + 2 + saltSize
	RC5        byte = 1
	Serpent    byte = 2
)

const (
	ECB byte = iota
	CBC
	PCBC
	CFB
	OFB
	CTR
	RD
)

var ErrInvalidFile = errors.New("corrupted file or invalid key")

func libraryMode(mode byte) ciphermodes.Mode {
	switch mode {
	case ECB:
		return ciphermodes.ECB
	case CBC:
		return ciphermodes.CBC
	case PCBC:
		return ciphermodes.PCBC
	case CFB:
		return ciphermodes.CFB
	case OFB:
		return ciphermodes.OFB
	case CTR:
		return ciphermodes.CTR
	case RD:
		return ciphermodes.RandomDelta
	default:
		panic("invalid mode")
	}
}

func ParseAlgorithm(name string) (byte, error) {
	switch name {
	case "rc5":
		return RC5, nil
	case "serpent":
		return Serpent, nil
	default:
		return 0, fmt.Errorf("unknown algorithm %q; choose rc5 or serpent", name)
	}
}

func ParseMode(name string) (byte, error) {
	switch strings.ToLower(name) {
	case "ecb":
		return ECB, nil
	case "cbc":
		return CBC, nil
	case "pcbc":
		return PCBC, nil
	case "cfb":
		return CFB, nil
	case "ofb":
		return OFB, nil
	case "ctr":
		return CTR, nil
	case "rd", "random-delta":
		return RD, nil
	default:
		return 0, fmt.Errorf("unknown mode %q; choose ECB, CBC, PCBC, CFB, OFB, CTR or RD", name)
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

func newBlock(algorithm byte, key []byte) (ciphermodes.BlockCipher, error) {
	switch algorithm {
	case RC5:
		block, err := rc5.NewRC5(rc5.DefaultWordBits, rc5.DefaultRounds)
		if err != nil {
			return nil, err
		}
		if err := block.SetRoundKeys(key); err != nil {
			return nil, err
		}
		return block, nil
	case Serpent:
		block, err := serpent.NewSerpent()
		if err != nil {
			return nil, err
		}
		if err := block.SetRoundKeys(key); err != nil {
			return nil, err
		}
		return block, nil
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

func Encrypt(plaintext, key []byte, algorithm byte, modes ...byte) ([]byte, error) {
	if len(plaintext) > api.MaxPlaintextSize {
		return nil, errors.New("file exceeds the 32 MiB limit")
	}
	if err := ValidateKey(key); err != nil {
		return nil, err
	}

	mode := CBC
	if len(modes) > 1 {
		return nil, errors.New("specify only one encryption mode")
	}
	if len(modes) == 1 {
		mode = modes[0]
	}
	if mode > RD {
		return nil, errors.New("unknown encryption mode")
	}
	header := make([]byte, headerSize)
	copy(header, magic)
	header[len(magic)] = algorithm
	header[len(magic)+1] = mode
	if _, err := rand.Read(header[len(magic)+2:]); err != nil {
		return nil, err
	}
	block, err := newBlock(algorithm, deriveKey(key, header, "encryption")[:len(key)])
	if err != nil {
		return nil, err
	}
	blockSize := block.BlockSize()
	padding := blockSize - len(plaintext)%blockSize
	data := make([]byte, len(header)+blockSize+len(plaintext)+padding, len(header)+blockSize+len(plaintext)+padding+sha256.Size)
	copy(data, header)
	iv := data[len(header) : len(header)+blockSize]
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	payload := data[len(header)+blockSize:]
	copy(payload, plaintext)
	for index := len(plaintext); index < len(payload); index++ {
		payload[index] = byte(padding)
	}
	result, err := ciphermodes.Encrypt(libraryMode(mode), block, iv, payload)
	if err != nil {
		return nil, err
	}
	copy(payload, result)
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
	mode := header[len(magic)+1]
	if !hmac.Equal(signature, tag(deriveKey(key, header, "authentication"), content)) {
		return nil, ErrInvalidFile
	}
	block, err := newBlock(header[len(magic)], deriveKey(key, header, "encryption")[:len(key)])
	if err != nil {
		return nil, err
	}
	blockSize := block.BlockSize()
	fields := content[headerSize:]
	if len(fields) < blockSize {
		return nil, ErrInvalidFile
	}

	iv, payload := fields[:blockSize], fields[blockSize:]
	if mode > RD || len(payload) == 0 || len(payload)%blockSize != 0 {
		return nil, ErrInvalidFile
	}
	plaintext, err := ciphermodes.Decrypt(libraryMode(mode), block, iv, payload)
	if err != nil {
		return nil, ErrInvalidFile
	}
	padding := int(plaintext[len(plaintext)-1])
	if padding < 1 || padding > blockSize || len(plaintext)-padding > api.MaxPlaintextSize {
		return nil, ErrInvalidFile
	}
	for _, value := range plaintext[len(plaintext)-padding:] {
		if int(value) != padding {
			return nil, ErrInvalidFile
		}
	}
	return plaintext[:len(plaintext)-padding], nil
}
