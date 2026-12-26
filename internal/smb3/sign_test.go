package smb3

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"testing"
)

func TestSignVerify_CMAC_RoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 16)
	msg := bytes.Repeat([]byte{0xAB}, 128)
	SignMessage(SignAlgoAESCMAC, key, msg)
	if !VerifyMessage(SignAlgoAESCMAC, key, msg) {
		t.Error("CMAC signature should verify")
	}
}

func TestSignVerify_GMAC_RoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 16)
	msg := bytes.Repeat([]byte{0xAB}, 128)
	// MessageId bytes at offset 24..32 must be present (valid header layout).
	SignMessage(SignAlgoAESGMAC, key, msg)
	if !VerifyMessage(SignAlgoAESGMAC, key, msg) {
		t.Error("GMAC signature should verify")
	}
}

func TestVerify_TamperedFails(t *testing.T) {
	for _, algo := range []uint16{SignAlgoAESCMAC, SignAlgoAESGMAC} {
		key := bytes.Repeat([]byte{0x42}, 16)
		msg := bytes.Repeat([]byte{0xAB}, 128)
		SignMessage(algo, key, msg)
		msg[100] ^= 0x01
		if VerifyMessage(algo, key, msg) {
			t.Errorf("algo=%x: tampered message should NOT verify", algo)
		}
	}
}

func TestVerify_WrongAlgoFails(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 16)
	msg := bytes.Repeat([]byte{0xAB}, 128)
	SignMessage(SignAlgoAESCMAC, key, msg)
	if VerifyMessage(SignAlgoAESGMAC, key, msg) {
		t.Error("CMAC-signed must not verify as GMAC")
	}
}

// TestGMAC_Nonce compares the signature with one built from the nonce that
// MS-SMB2 3.1.4.1 describes: MessageId, bit 0 for the server, bit 1 for CANCEL.
func TestGMAC_Nonce(t *testing.T) {
	const response, async = 1, 2
	const cancel, changeNotify, read = 0x0C, 0x0F, 0x08
	for _, tc := range []struct {
		name    string
		command uint16
		flags   uint32
		want    byte
	}{
		{"request", read, 0, 0},
		{"response", read, response, 1},
		{"async response", changeNotify, response | async, 1},
		{"CANCEL by MessageId", cancel, 0, 2},
		{"CANCEL by AsyncId", cancel, async, 2},
	} {
		key := bytes.Repeat([]byte{0x42}, 16)
		msg := bytes.Repeat([]byte{0xAB}, 80)
		binary.LittleEndian.PutUint16(msg[12:], tc.command)
		binary.LittleEndian.PutUint32(msg[16:], tc.flags|0x08)
		binary.LittleEndian.PutUint64(msg[24:], 0x1122334455667788)
		clear(msg[48:64])

		block, _ := aes.NewCipher(key)
		gcm, _ := cipher.NewGCM(block)
		nonce := []byte{0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, tc.want, 0, 0, 0}
		want := gcm.Seal(nil, nonce, nil, msg)

		SignMessage(SignAlgoAESGMAC, key, msg)
		if !bytes.Equal(msg[48:64], want) {
			t.Errorf("%s: signature %x, want %x", tc.name, msg[48:64], want)
		}
		copy(msg[48:64], want)
		if !VerifyMessage(SignAlgoAESGMAC, key, msg) {
			t.Errorf("%s: the signature of the specification is refused", tc.name)
		}
	}
}
