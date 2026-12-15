package filecrypt

import (
	"bytes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"crypto-project/internal/api"
	"github.com/ariollex/crypto/algorithms/rc5"
	"github.com/ariollex/crypto/algorithms/serpent"
)

const (
	magic           = "CP01"
	saltSize        = 16
	headerSize      = len(magic) + 1 + saltSize
	RC5        byte = 1
	Serpent    byte = 2
)

var ErrInvalidFile = errors.New("corrupted file or invalid key")

type blockCipher struct {
	size    int
	encrypt func([]byte) ([]byte, error)
	decrypt func([]byte) ([]byte, error)
}

func (block blockCipher) BlockSize() int {
	return block.size
}

func (block blockCipher) Encrypt(dst, src []byte) {
	data, err := block.encrypt(src[:block.size])
	if err != nil {
		panic(err)
	}
	copy(dst, data)
}

func (block blockCipher) Decrypt(dst, src []byte) {
	data, err := block.decrypt(src[:block.size])
	if err != nil {
		panic(err)
	}
	copy(dst, data)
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

func ValidateKey(key []byte) error {
	switch len(key) {
	case 16, 24, 32:
		return nil
	default:
		return errors.New("key must contain 16, 24, or 32 bytes encoded as hexadecimal")
	}
}

func newBlock(algorithm byte, key []byte) (cipher.Block, error) {
	switch algorithm {
	case RC5:
		block, err := rc5.NewRC5(rc5.DefaultWordBits, rc5.DefaultRounds)
		if err != nil {
			return nil, err
		}
		if err := block.SetRoundKeys(key); err != nil {
			return nil, err
		}
		return blockCipher{block.BlockSize(), block.EncryptBlock, block.DecryptBlock}, nil
	case Serpent:
		block, err := serpent.NewSerpent()
		if err != nil {
			return nil, err
		}
		if err := block.SetRoundKeys(key); err != nil {
			return nil, err
		}
		return blockCipher{block.BlockSize(), block.EncryptBlock, block.DecryptBlock}, nil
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

func Encrypt(plaintext, key []byte, algorithm byte) ([]byte, error) {
	if len(plaintext) > api.MaxPlaintextSize {
		return nil, errors.New("file exceeds the 32 MiB limit")
	}
	if err := ValidateKey(key); err != nil {
		return nil, err
	}

	header := make([]byte, headerSize)
	copy(header, magic)
	header[len(magic)] = algorithm
	rand.Read(header[len(magic)+1:])
	block, err := newBlock(algorithm, deriveKey(key, header, "encryption")[:len(key)])
	if err != nil {
		return nil, err
	}
	blockSize := block.BlockSize()
	padding := blockSize - len(plaintext)%blockSize
	data := make([]byte, headerSize+blockSize+len(plaintext)+padding, headerSize+blockSize+len(plaintext)+padding+sha256.Size)
	copy(data, header)
	iv := data[headerSize : headerSize+blockSize]
	rand.Read(iv)
	payload := data[headerSize+blockSize:]
	copy(payload, plaintext)
	for index := len(plaintext); index < len(payload); index++ {
		payload[index] = byte(padding)
	}
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(payload, payload)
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
	if !hmac.Equal(signature, tag(deriveKey(key, header, "authentication"), content)) {
		return nil, ErrInvalidFile
	}
	block, err := newBlock(header[len(magic)], deriveKey(key, header, "encryption")[:len(key)])
	if err != nil {
		return nil, err
	}
	blockSize := block.BlockSize()
	fields := content[headerSize:]
	if len(fields) < 2*blockSize || len(fields)%blockSize != 0 {
		return nil, ErrInvalidFile
	}

	plaintext := make([]byte, len(fields)-blockSize)
	cipher.NewCBCDecrypter(block, fields[:blockSize]).CryptBlocks(plaintext, fields[blockSize:])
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
