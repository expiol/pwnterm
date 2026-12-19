package plugin

import (
	"encoding/hex"
	"testing"
)

// Vectors generated with Python hashlib.blake2b(digest_size=64).
func TestBlake2b512Vectors(t *testing.T) {
	pattern := make([]byte, 257)
	for i := 0; i < 256; i++ {
		pattern[i] = byte(i)
	}
	pattern[256] = 'x'
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"empty", nil, "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"},
		{"abc", []byte("abc"), "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"},
		{"hello world", []byte("hello world"), "021ced8799296ceca557832ab941a50b4a11f83478cf141f51f933f653ab9fbcc05a037cddbed06e309bf334942c4e58cdf1a46e237911ccd7fcf9787cbc7fd0"},
		{"128a", []byte(repeatByte('a', 128)), "fc6c71f688f43ea7d60817478808f3cac753e61571865c95adbc2d9122c943a76b92c2cb1047ef3fe7bf6e436ec1d0a99a9e5b216780bf7fed9d7ca91d3a8f3b"},
		{"129a", []byte(repeatByte('a', 129)), "55e6e0eb418149a8af92fd9ddc99254781b2f522a131b4f4d984404b71a00e1167b8124d5dcddd4c6977b299392335d6edd303da6d344d74bbef2d38101b232b"},
		{"257pattern", pattern, "4e0156699c93185055317e5b3b438db106368bc2f9b539728c55b6f5607c564b9348d3cababfe86216547f6b87ba705fbd8edebceba2d7b07613e40353965a01"},
	}
	for _, tc := range cases {
		got := blake2b512(tc.data)
		if hex.EncodeToString(got[:]) != tc.want {
			t.Errorf("%s: got %x want %s", tc.name, got, tc.want)
		}
	}
}

func repeatByte(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}
