package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/geomys/ascon-wycheproof-gen/internal/ascon"
	"os"
)

type vf struct {
	TestGroups []struct {
		Tests []struct {
			TCID                               int `json:"tcId"`
			Key, IV, AAD, Msg, CT, Tag, Result string
		} `json:"tests"`
	} `json:"testGroups"`
}

func hx(s string) []byte {
	b, e := hex.DecodeString(s)
	if e != nil {
		panic(e)
	}
	return b
}
func main() {
	path := flag.String("vectors", "testvectors/ascon_sp800_232_aead128_test.json", "")
	min := flag.Int("min", 0, "")
	max := flag.Int("max", int(^uint(0)>>1), "")
	flag.Parse()
	d, e := os.ReadFile(*path)
	if e != nil {
		panic(e)
	}
	var f vf
	if e = json.Unmarshal(d, &f); e != nil {
		panic(e)
	}
	for _, g := range f.TestGroups {
		for _, v := range g.Tests {
			if v.TCID < *min || v.TCID > *max {
				continue
			}
			a, e := ascon.New(hx(v.Key))
			if e != nil {
				fmt.Printf("KILLED tcId=%d reason=new:%v\n", v.TCID, e)
				os.Exit(1)
			}
			sealed := append(hx(v.CT), hx(v.Tag)...)
			if v.Result == "valid" {
				got := a.Seal(nil, hx(v.IV), hx(v.Msg), hx(v.AAD))
				if string(got) != string(sealed) {
					fmt.Printf("KILLED tcId=%d reason=seal\n", v.TCID)
					os.Exit(1)
				}
				p, e := a.Open(nil, hx(v.IV), sealed, hx(v.AAD))
				if e != nil || string(p) != string(hx(v.Msg)) {
					fmt.Printf("KILLED tcId=%d reason=open\n", v.TCID)
					os.Exit(1)
				}
			} else {
				if _, e := a.Open(nil, hx(v.IV), sealed, hx(v.AAD)); e == nil {
					fmt.Printf("KILLED tcId=%d reason=accepted-invalid\n", v.TCID)
					os.Exit(1)
				}
			}
		}
	}
	fmt.Println("SURVIVED")
}
