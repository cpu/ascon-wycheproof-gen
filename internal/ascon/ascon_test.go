package ascon

import (
	"encoding/hex"
	"testing"
)

func TestNISTKAT1(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	nonce, _ := hex.DecodeString("101112131415161718191a1b1c1d1e1f")
	want, _ := hex.DecodeString("4f9c278211bec9316bf68f46ee8b2ec6")
	a, _ := New(key)
	got := a.Seal(nil, nonce, nil, nil)
	if string(got) != string(want) {
		t.Fatalf("got %x want %x", got, want)
	}
	pt, err := a.Open(nil, nonce, got, nil)
	if err != nil || len(pt) != 0 {
		t.Fatalf("open: %x %v", pt, err)
	}
}
