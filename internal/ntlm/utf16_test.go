package ntlm

import (
	"encoding/binary"
	"testing"
)

// Names outside the Basic Multilingual Plane take two UTF-16 code units, and a
// name from the network may hold only one half of such a pair.
func TestDecodeAuthenticate_Surrogates(t *testing.T) {
	for _, tc := range []struct {
		wire []byte
		want string
	}{
		{UTF16LE("ü😀"), "ü😀"},
		{[]byte{'a', 0, 0x3d, 0xd8}, "a\uFFFD"}, // a high half at the end
		{[]byte{0x00, 0xde, 'a', 0}, "\uFFFDa"}, // a low half alone
		{[]byte{'a', 0, 'b'}, "a"},              // half a code unit
	} {
		msg := make([]byte, 64)
		copy(msg, Signature[:])
		msg[8] = byte(MessageTypeAuthenticate)
		for _, at := range []int{28, 36, 44} {
			binary.LittleEndian.PutUint16(msg[at:], uint16(len(tc.wire)))
			binary.LittleEndian.PutUint32(msg[at+4:], 64)
		}
		binary.LittleEndian.PutUint32(msg[60:], uint32(NegotiateUnicode))
		got, err := DecodeAuthenticate(append(msg, tc.wire...))
		if err != nil {
			t.Fatal(err)
		}
		if got.UserName != tc.want || got.DomainName != tc.want || got.Workstation != tc.want {
			t.Errorf("% x: got %q, %q, %q, want %q", tc.wire, got.UserName, got.DomainName, got.Workstation, tc.want)
		}
	}
}

// Windows, macOS and Linux upper-case a user name one UTF-16 code unit at a
// time, which leaves characters made of two units as they are.
func TestNTOWFv2_UpperCasesOnlyTheBMP(t *testing.T) {
	var hash [16]byte
	if NTOWFv2(hash, "ü𐐨", "d") != NTOWFv2(hash, "Ü𐐨", "d") {
		t.Error("ü was not upper-cased")
	}
	if NTOWFv2(hash, "𐐨", "d") == NTOWFv2(hash, "𐐀", "d") {
		t.Error("a character outside the BMP was upper-cased")
	}
}
