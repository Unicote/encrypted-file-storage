package api

const (
	MaxPlaintextSize = 32 * 1024 * 1024
	MaxEncryptedSize = MaxPlaintextSize + 128
)

type Credentials struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

type Session struct {
	Token string `json:"token"`
}

type File struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

type Error struct {
	Message string `json:"error"`
}
