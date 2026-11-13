package task

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/cloudflare/circl/hpke"
	"golang.org/x/crypto/hkdf"
)

// suite is HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
// AES-128-GCM: the suite DAP uses.
var (
	kemID = hpke.KEM_X25519_HKDF_SHA256
	suite = hpke.NewSuite(kemID, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM)
)

// HPKE "info" labels: a ciphertext made for one purpose can't be opened as
// another.
const (
	InfoHelperShare = "nymprio/v1 helper input share"
	InfoAggShare    = "nymprio/v1 aggregate share"
)

// NewHPKEKey makes an X25519 key pair (public, private).
func NewHPKEKey() ([]byte, []byte, error) {
	pk, sk, err := kemID.Scheme().GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	pb, err := pk.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	sb, err := sk.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return pb, sb, nil
}

// Seal encrypts pt to public key pub; the result is enc || ciphertext.
func Seal(pub []byte, info string, aad, pt []byte) ([]byte, error) {
	pk, err := kemID.Scheme().UnmarshalBinaryPublicKey(pub)
	if err != nil {
		return nil, err
	}
	snd, err := suite.NewSender(pk, []byte(info))
	if err != nil {
		return nil, err
	}
	enc, sealer, err := snd.Setup(rand.Reader)
	if err != nil {
		return nil, err
	}
	ct, err := sealer.Seal(pt, aad)
	if err != nil {
		return nil, err
	}
	return append(enc, ct...), nil
}

// Open decrypts a Seal result with private key priv.
func Open(priv []byte, info string, aad, sealed []byte) ([]byte, error) {
	sch := kemID.Scheme()
	n := sch.CiphertextSize()
	if len(sealed) < n {
		return nil, errors.New("sealed share too short")
	}
	sk, err := sch.UnmarshalBinaryPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	rcv, err := suite.NewReceiver(sk, []byte(info))
	if err != nil {
		return nil, err
	}
	opener, err := rcv.Setup(sealed[:n])
	if err != nil {
		return nil, err
	}
	return opener.Open(sealed[n:], aad)
}

// ReportAAD binds a helper share to its task, report id, window and public
// share: the leader can't move it to another report or task.
func ReportAAD(taskID string, id []byte, window int64, public []byte) []byte {
	b := []byte(taskID)
	b = append(b, 0)
	b = append(b, id...)
	b = binary.BigEndian.AppendUint64(b, uint64(window))
	return append(b, public...)
}

// AggAAD binds a sealed aggregate share to its task, window, role, count
// and checksum.
func AggAAD(taskID string, window int64, role string, count uint64, checksum []byte) []byte {
	b := []byte(taskID + "\x00" + role + "\x00")
	b = binary.BigEndian.AppendUint64(b, uint64(window))
	b = binary.BigEndian.AppendUint64(b, count)
	return append(b, checksum...)
}

// CollectMessage is what the collector signs to release window w. The
// aggregators store the nonce of the request that released a window: the
// same request again gets the same answer, any other is refused.
func CollectMessage(taskID string, window int64, nonce []byte) []byte {
	b := []byte("nymprio/v1 collect\x00" + taskID + "\x00")
	b = binary.BigEndian.AppendUint64(b, uint64(window))
	return append(b, nonce...)
}

// AuthKey derives the leader<->helper message key from the shared verify
// key (both aggregators hold it, nobody else does).
func AuthKey(verifyKey []byte, taskID string) []byte {
	r := hkdf.New(sha256.New, verifyKey, []byte(taskID), []byte("nymprio/v1 leader-helper auth"))
	k := make([]byte, 32)
	if _, err := r.Read(k); err != nil {
		panic(err)
	}
	return k
}

// MAC authenticates a leader<->helper message. dir is "L>H" or "H>L", so
// an answer can't be replayed as a request.
func MAC(key []byte, dir, kind, req string, body []byte) []byte {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "%s\x00%s\x00%s\x00", dir, kind, req)
	m.Write(body)
	return m.Sum(nil)
}

// CheckMAC verifies MAC in constant time.
func CheckMAC(key []byte, dir, kind, req string, body, mac []byte) bool {
	return hmac.Equal(MAC(key, dir, kind, req, body), mac)
}

// CollectorKeys is the collector's private key file.
type CollectorKeys struct {
	HPKEPublic  []byte `json:"hpke_public"`
	HPKEPrivate []byte `json:"hpke_private"`
	SignPrivate []byte `json:"sign_private"`
}

// CollectorPublic is what the collector hands to the leader for the task.
type CollectorPublic struct {
	Key  []byte `json:"collector_key"`
	Sign []byte `json:"collector_sign"`
}

// NewCollectorKeys makes a collector key pair set.
func NewCollectorKeys() (*CollectorKeys, error) {
	pub, priv, err := NewHPKEKey()
	if err != nil {
		return nil, err
	}
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &CollectorKeys{HPKEPublic: pub, HPKEPrivate: priv, SignPrivate: sk}, nil
}

// Public returns the public half.
func (k *CollectorKeys) Public() CollectorPublic {
	return CollectorPublic{Key: k.HPKEPublic, Sign: ed25519.PrivateKey(k.SignPrivate).Public().(ed25519.PublicKey)}
}

// WriteSecret writes v as JSON readable only by the owner, refusing to
// overwrite an existing file.
func WriteSecret(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// WriteJSON writes v as indented JSON (public files).
func WriteJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// ReadJSON reads a JSON file into v.
func ReadJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// LoadCollectorKeys reads the collector's private key file.
func LoadCollectorKeys(path string) (*CollectorKeys, error) {
	var k CollectorKeys
	if err := ReadJSON(path, &k); err != nil {
		return nil, err
	}
	if len(k.HPKEPrivate) == 0 || len(k.SignPrivate) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%s is not a collector key file", path)
	}
	return &k, nil
}
