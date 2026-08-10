package ascon

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type vectorFile struct {
	TestGroups []struct {
		Tests []struct {
			TCID                               int `json:"tcId"`
			Key, IV, AAD, Msg, CT, Tag, Result string
		} `json:"tests"`
	} `json:"testGroups"`
}

func decode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestActiveWycheproofVectors(t *testing.T) {
	path := os.Getenv("ASCON_VECTOR_FILE")
	if path == "" {
		path = "../../testvectors/active.json"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err = json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	for _, g := range f.TestGroups {
		for _, v := range g.Tests {
			v := v
			t.Run(string(rune(v.TCID)), func(t *testing.T) {
				key, nonce, aad, msg := decode(t, v.Key), decode(t, v.IV), decode(t, v.AAD), decode(t, v.Msg)
				ct, tag := decode(t, v.CT), decode(t, v.Tag)
				sealed := append(append([]byte{}, ct...), tag...)
				a, err := New(key)
				if err != nil {
					if v.Result == "invalid" {
						return
					}
					t.Fatal(err)
				}
				if v.Result == "valid" {
					got := a.Seal(nil, nonce, msg, aad)
					if string(got) != string(sealed) {
						t.Fatalf("tcId %d seal got %x want %x", v.TCID, got, sealed)
					}
					opened, err := a.Open(nil, nonce, sealed, aad)
					if err != nil || string(opened) != string(msg) {
						t.Fatalf("tcId %d open got %x err %v", v.TCID, opened, err)
					}
				} else {
					if _, err := a.Open(nil, nonce, sealed, aad); err == nil {
						t.Fatalf("tcId %d accepted invalid vector", v.TCID)
					}
				}
			})
		}
	}
}
