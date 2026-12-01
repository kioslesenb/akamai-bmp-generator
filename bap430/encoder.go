package bap430

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/bits"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	separator = "-1,2,-94,"
	version   = "4.3.0"
	rsaPEM    = `-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCy6MZCHFkCceIPw2AHHnSdTckX
aD2d7W4zMQEfDPil01O7avuUw+IFEY1ap6qrwScbeuKp/63sNEumI/bz5wtNdf6G
rCCPRQGB7brjE468euFFi2+zIYQWDlv3FH3kkfc9aZJAvuSyIQVv7YAVwSpFCM3c
cmD0GuxAIRckhuvqvQIDAQAB
-----END PUBLIC KEY-----`
)

type Field struct {
	ID    string `json:"id"`
	Value string `json:"value"`
}

type Collection struct {
	Fields        []Field `json:"fields"`
	SecurityPatch string  `json:"security_patch"`
	Flags         [4]bool `json:"flags,omitempty"`
}

type Signals struct {
	PoWResponse       string `json:"pow_response,omitempty"`
	CCAToken          string `json:"cca_token,omitempty"`
	PoWToken          string `json:"pow_token,omitempty"`
	ServerSignal      string `json:"server_signal,omitempty"`
	CPRSignal         string `json:"cpr_signal,omitempty"`
	DeviceID          string `json:"device_id,omitempty"`
	CPRToken          string `json:"cpr_token,omitempty"`
	IntegritySignal   string `json:"integrity_signal,omitempty"`
	AttestationSignal string `json:"attestation_signal,omitempty"`
	Metadata          string `json:"metadata,omitempty"`
}

type Session struct {
	mu      sync.Mutex
	aesKey  [16]byte
	hmacKey [32]byte
	header  string
	mt      mt19937
}

type mt19937 struct {
	state [624]uint32
	index int
}

func New() (*Session, error) {
	block, _ := pem.Decode([]byte(rsaPEM))
	if block == nil {
		return nil, errors.New("invalid RSA public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	publicKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("RSA public key has an unexpected type")
	}
	return newSession(publicKey)
}

func newSession(publicKey *rsa.PublicKey) (*Session, error) {
	session := &Session{}
	if _, err := rand.Read(session.aesKey[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(session.hmacKey[:]); err != nil {
		return nil, err
	}
	encryptedAES, err := rsa.EncryptPKCS1v15(rand.Reader, publicKey, session.aesKey[:])
	if err != nil {
		return nil, err
	}
	encryptedHMAC, err := rsa.EncryptPKCS1v15(rand.Reader, publicKey, session.hmacKey[:])
	if err != nil {
		return nil, err
	}
	session.header = fmt.Sprintf("6,a,%s,%s",
		base64.StdEncoding.EncodeToString(encryptedAES),
		base64.StdEncoding.EncodeToString(encryptedHMAC))
	var seed [4]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	session.mt.state[0] = binary.LittleEndian.Uint32(seed[:])
	for i := 1; i < len(session.mt.state); i++ {
		previous := session.mt.state[i-1]
		session.mt.state[i] = 1812433253*(previous^(previous>>30)) + uint32(i)
	}
	session.mt.index = len(session.mt.state)
	return session, nil
}

func (collection Collection) serialize() (string, error) {
	if len(collection.Fields) == 0 {
		return "", errors.New("collection.fields must not be empty")
	}
	var serialized strings.Builder
	serialized.WriteString(version)
	seen := make(map[string]bool, len(collection.Fields))
	for _, field := range collection.Fields {
		id, err := strconv.Atoi(field.ID)
		if err != nil || id < 0 || strconv.Itoa(id) != field.ID {
			return "", fmt.Errorf("invalid field id %q", field.ID)
		}
		if seen[field.ID] || field.ID == "-164" || field.ID == "-170" {
			return "", fmt.Errorf("duplicate or native field %s", field.ID)
		}
		if strings.Contains(field.Value, separator) || strings.IndexByte(field.Value, 0) >= 0 {
			return "", fmt.Errorf("field %s contains a reserved delimiter", field.ID)
		}
		seen[field.ID] = true
		serialized.WriteString(separator)
		serialized.WriteString(field.ID)
		serialized.WriteByte(',')
		serialized.WriteString(field.Value)
	}
	if strings.Contains(collection.SecurityPatch, separator) || strings.IndexByte(collection.SecurityPatch, 0) >= 0 {
		return "", errors.New("invalid security_patch")
	}
	serialized.WriteString(separator)
	serialized.WriteString("-164,")
	serialized.WriteString(collection.SecurityPatch)
	return serialized.String(), nil
}

func (session *Session) Generate(collection Collection, signals Signals) (string, error) {
	if session == nil {
		return "", errors.New("session is nil")
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.header == "" {
		return "", errors.New("session must be initialized with New")
	}
	serialized, err := collection.serialize()
	if err != nil {
		return "", err
	}
	metadata := signals.Metadata
	if metadata == "" {
		integrity := signals.IntegritySignal
		if integrity == "" {
			integrity = "0"
		}
		attestation := signals.AttestationSignal
		if attestation == "" {
			attestation = "0"
		}
		metadata = strings.Join([]string{
			signals.CPRSignal,
			signals.DeviceID,
			signals.CPRToken,
			version,
			integrity,
			attestation,
		}, "&&&")
	}
	parts := strings.Split(metadata, "&&&")
	if len(parts) != 6 || parts[3] != version {
		return "", errors.New("4.3.0 metadata requires six &&&-separated values, with version in position four")
	}
	powToken := signals.PoWToken
	if powToken == "" {
		powToken = signals.CCAToken
	}
	trailing := []string{signals.PoWResponse, powToken, signals.ServerSignal, metadata}
	for _, signal := range trailing {
		if strings.IndexAny(signal, "$\x00") >= 0 {
			return "", errors.New("signal contains a reserved delimiter")
		}
	}
	plaintext := serialized + separator + "-170," + session.mt.verification(collection.Flags)
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	padded := []byte(plaintext)
	padding := aes.BlockSize - len(padded)%aes.BlockSize
	for i := 0; i < padding; i++ {
		padded = append(padded, byte(padding))
	}
	block, err := aes.NewCipher(session.aesKey[:])
	if err != nil {
		return "", err
	}
	sealed := make([]byte, aes.BlockSize+len(padded), aes.BlockSize+len(padded)+sha256.Size)
	copy(sealed, iv)
	aesStart := time.Now()
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(sealed[aes.BlockSize:], padded)
	hmacStart := time.Now()
	mac := hmac.New(sha256.New, session.hmacKey[:])
	_, _ = mac.Write(sealed)
	sealed = mac.Sum(sealed)
	base64Start := time.Now()
	encoded := base64.StdEncoding.EncodeToString(sealed)
	microseconds := func(duration time.Duration) int64 {
		value := duration.Microseconds()
		if value < 1 {
			return 1
		}
		return value
	}
	timing := fmt.Sprintf("%d,%d,%d",
		microseconds(hmacStart.Sub(aesStart)),
		microseconds(base64Start.Sub(hmacStart)),
		microseconds(time.Since(base64Start)))
	return strings.Join([]string{
		session.header,
		encoded,
		timing,
		trailing[0],
		trailing[1],
		trailing[2],
		trailing[3],
	}, "$"), nil
}

func (mt *mt19937) extract() uint32 {
	if mt.index >= len(mt.state) {
		for i := range mt.state {
			y := mt.state[i]&0x80000000 | mt.state[(i+1)%len(mt.state)]&0x7fffffff
			mt.state[i] = mt.state[(i+397)%len(mt.state)] ^ y>>1
			if y&1 != 0 {
				mt.state[i] ^= 0x9908b0df
			}
		}
		mt.index = 0
	}
	y := mt.state[mt.index]
	mt.index++
	y ^= y >> 11
	y ^= (y & 0x013a58ad) << 7
	y ^= (y & 0x0001df8c) << 15
	y ^= y >> 18
	return y
}

func (mt *mt19937) bounded(maximum uint32) uint32 {
	width := bits.Len32(maximum - 1)
	mask := uint32(1<<width) - 1
	for {
		value := mt.extract() & mask
		if value < maximum {
			return value + 1
		}
	}
}

func (mt *mt19937) verification(flags [4]bool) string {
	multipliers := [4]uint32{7, 8, 9, 5}
	values := make([]string, len(multipliers))
	var check uint32
	for i, multiplier := range multipliers {
		value := mt.bounded(1000) * multiplier
		if flags[i] {
			value += mt.bounded(multiplier - 1)
		}
		check ^= value
		values[i] = strconv.FormatUint(uint64(check), 10)
	}
	return strings.Join(values, ",")
}
