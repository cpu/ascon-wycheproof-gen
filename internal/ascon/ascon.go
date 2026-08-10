// Package ascon implements Ascon-AEAD128 from NIST SP 800-232.
//
// Portions are structurally adapted from Cloudflare CIRCL v1.6.5's Ascon
// implementation (Copyright 2019 Cloudflare, BSD 3-Clause) and modified for
// the standardized IV, little-endian byte order, padding, and domain
// separation conventions. See ../../LICENSES/CIRCL-BSD-3-Clause.txt.
package ascon

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/bits"
)

const (
	KeySize   = 16
	NonceSize = 16
	TagSize   = 16
	rate      = 16
	permA     = 12
	permB     = 8
	iv        = uint64(0x00001000808c0001)
)

var (
	ErrKeySize    = errors.New("ascon: bad key size")
	ErrNonceSize  = errors.New("ascon: bad nonce size")
	ErrDecryption = errors.New("ascon: invalid ciphertext")
)

type Cipher struct{ key [2]uint64 }

func New(key []byte) (*Cipher, error) {
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	return &Cipher{key: [2]uint64{binary.LittleEndian.Uint64(key[:8]), binary.LittleEndian.Uint64(key[8:])}}, nil
}

func (a *Cipher) NonceSize() int { return NonceSize }
func (a *Cipher) Overhead() int  { return TagSize }

func (a *Cipher) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != NonceSize {
		panic(ErrNonceSize)
	}
	ret, out := sliceForAppend(dst, len(plaintext)+TagSize)
	ciphertext, tag := out[:len(plaintext)], out[len(plaintext):]
	var s [5]uint64
	a.initialize(nonce, &s)
	absorbAssociatedData(additionalData, &s)
	processText(plaintext, ciphertext, true, &s)
	a.finalize(tag, &s)
	return ret
}

func (a *Cipher) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		panic(ErrNonceSize)
	}
	if len(ciphertext) < TagSize {
		return nil, ErrDecryption
	}
	ptLen := len(ciphertext) - TagSize
	ret, plaintext := sliceForAppend(dst, ptLen)
	body, gotTag := ciphertext[:ptLen], ciphertext[ptLen:]
	var s [5]uint64
	a.initialize(nonce, &s)
	absorbAssociatedData(additionalData, &s)
	processText(body, plaintext, false, &s)
	var wantTag [TagSize]byte
	a.finalize(wantTag[:], &s)
	if subtle.ConstantTimeCompare(gotTag, wantTag[:]) == 0 {
		clear(plaintext)
		return nil, ErrDecryption
	}
	return ret, nil
}

func (a *Cipher) initialize(nonce []byte, s *[5]uint64) {
	s[0] = iv
	s[1] = a.key[0]
	s[2] = a.key[1]
	s[3] = binary.LittleEndian.Uint64(nonce[:8])
	s[4] = binary.LittleEndian.Uint64(nonce[8:])
	permute(permA, s)
	s[3] ^= a.key[0]
	s[4] ^= a.key[1]
}

func absorbAssociatedData(ad []byte, s *[5]uint64) {
	if len(ad) != 0 {
		for len(ad) >= rate {
			s[0] ^= binary.LittleEndian.Uint64(ad[:8])
			s[1] ^= binary.LittleEndian.Uint64(ad[8:16])
			permute(permB, s)
			ad = ad[rate:]
		}
		absorbPartial(ad, s)
		permute(permB, s)
	}
	s[4] ^= uint64(0x80) << 56
}

func absorbPartial(in []byte, s *[5]uint64) {
	for i, b := range in {
		s[i/8] ^= uint64(b) << (8 * (i % 8))
	}
	s[len(in)/8] ^= uint64(1) << (8 * (len(in) % 8))
}

func processText(in, out []byte, encrypt bool, s *[5]uint64) {
	for len(in) >= rate {
		for i := 0; i < rate; i += 8 {
			w := binary.LittleEndian.Uint64(in[i : i+8])
			if encrypt {
				s[i/8] ^= w
				binary.LittleEndian.PutUint64(out[i:i+8], s[i/8])
			} else {
				binary.LittleEndian.PutUint64(out[i:i+8], s[i/8]^w)
				s[i/8] = w
			}
		}
		permute(permB, s)
		in, out = in[rate:], out[rate:]
	}
	for i, b := range in {
		shift := 8 * (i % 8)
		stateByte := byte(s[i/8] >> shift)
		outByte := stateByte ^ b
		out[i] = outByte
		insert := outByte
		if !encrypt {
			insert = b
		}
		s[i/8] = (s[i/8] &^ (uint64(0xff) << shift)) | uint64(insert)<<shift
	}
	s[len(in)/8] ^= uint64(1) << (8 * (len(in) % 8))
}

func (a *Cipher) finalize(tag []byte, s *[5]uint64) {
	s[2] ^= a.key[0]
	s[3] ^= a.key[1]
	permute(permA, s)
	s[3] ^= a.key[0]
	s[4] ^= a.key[1]
	binary.LittleEndian.PutUint64(tag[:8], s[3])
	binary.LittleEndian.PutUint64(tag[8:], s[4])
}

func permute(rounds int, s *[5]uint64) {
	x0, x1, x2, x3, x4 := s[0], s[1], s[2], s[3], s[4]
	for i := permA - rounds; i < permA; i++ {
		x2 ^= uint64((0xf-i)<<4 | i)
		x0 ^= x4
		x4 ^= x3
		x2 ^= x1
		t0 := x0 ^ (^x1 & x2)
		t1 := x1 ^ (^x2 & x3)
		t2 := x2 ^ (^x3 & x4)
		t3 := x3 ^ (^x4 & x0)
		t4 := x4 ^ (^x0 & x1)
		t1 ^= t0
		t0 ^= t4
		t3 ^= t2
		t2 = ^t2
		x0, x1, x2, x3, x4 = t0, t1, t2, t3, t4
		x0 ^= bits.RotateLeft64(x0, -19) ^ bits.RotateLeft64(x0, -28)
		x1 ^= bits.RotateLeft64(x1, -61) ^ bits.RotateLeft64(x1, -39)
		x2 ^= bits.RotateLeft64(x2, -1) ^ bits.RotateLeft64(x2, -6)
		x3 ^= bits.RotateLeft64(x3, -10) ^ bits.RotateLeft64(x3, -17)
		x4 ^= bits.RotateLeft64(x4, -7) ^ bits.RotateLeft64(x4, -41)
	}
	s[0], s[1], s[2], s[3], s[4] = x0, x1, x2, x3, x4
}

func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	return head, head[len(in):]
}
