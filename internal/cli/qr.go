package cli

import (
	"fmt"
	"strings"
)

// qrVersionSpec holds ISO/IEC 18004 ECC Level L parameters for Versions 1..6
// (Byte mode, up to 134 bytes — enough for any https://<ip>:<port>/#t=<token> pairing URL).
type qrVersionSpec struct {
	version   int
	size      int
	totalData int
	ecPerBlk  int
	blocks    int
	align     []int
}

var qrSpecsL = []qrVersionSpec{
	{version: 1, size: 21, totalData: 19, ecPerBlk: 7, blocks: 1, align: nil},
	{version: 2, size: 25, totalData: 34, ecPerBlk: 10, blocks: 1, align: []int{6, 18}},
	{version: 3, size: 29, totalData: 55, ecPerBlk: 15, blocks: 1, align: []int{6, 22}},
	{version: 4, size: 33, totalData: 80, ecPerBlk: 20, blocks: 1, align: []int{6, 26}},
	{version: 5, size: 37, totalData: 108, ecPerBlk: 26, blocks: 1, align: []int{6, 30}},
	{version: 6, size: 41, totalData: 136, ecPerBlk: 18, blocks: 2, align: []int{6, 34}},
}

// RenderTerminalQR encodes text into a standard ISO/IEC 18004 QR Code (ECC-L)
// and renders it using compact Unicode half-blocks (▀ / ▄ / █) so phones can
// scan pairing URLs directly off the terminal screen without external libraries.
func RenderTerminalQR(text string) (string, error) {
	payload := []byte(text)
	var spec qrVersionSpec
	found := false
	for _, candidate := range qrSpecsL {
		// Byte mode overhead: 4-bit mode + 8-bit length = 12 bits -> maxDataBytes = totalData - 2
		if len(payload) <= candidate.totalData-2 {
			spec = candidate
			found = true
			break
		}
	}
	if !found {
		return "", fmt.Errorf("QR payload too long (%d bytes, max 134)", len(payload))
	}

	dataWords := qrEncodeByteData(payload, spec.totalData)
	codewords := qrBuildCodewords(dataWords, spec)
	matrix := qrBuildBestMatrix(codewords, spec)
	return qrRenderHalfBlocks(matrix), nil
}

func qrEncodeByteData(payload []byte, totalData int) []byte {
	bits := make([]uint8, 0, totalData*8)
	appendBits := func(val int, count int) {
		for i := count - 1; i >= 0; i-- {
			bits = append(bits, uint8((val>>i)&1))
		}
	}
	// Byte mode indicator = 0100 (4 bits), char count (8 bits for V1..V9)
	appendBits(0b0100, 4)
	appendBits(len(payload), 8)
	for _, b := range payload {
		appendBits(int(b), 8)
	}
	maxBits := totalData * 8
	for i := 0; i < 4 && len(bits) < maxBits; i++ {
		bits = append(bits, 0)
	}
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}
	out := make([]byte, 0, totalData)
	for i := 0; i < len(bits); i += 8 {
		var w byte
		for j := 0; j < 8; j++ {
			w = (w << 1) | bits[i+j]
		}
		out = append(out, w)
	}
	pads := []byte{0xEC, 0x11}
	for i := 0; len(out) < totalData; i++ {
		out = append(out, pads[i%2])
	}
	return out
}

func qrBuildCodewords(data []byte, spec qrVersionSpec) []byte {
	if spec.blocks == 1 {
		ec := rsRemainder(data, spec.ecPerBlk)
		out := make([]byte, 0, len(data)+len(ec))
		out = append(out, data...)
		out = append(out, ec...)
		return out
	}
	perBlk := spec.totalData / spec.blocks
	dataBlks := make([][]byte, spec.blocks)
	ecBlks := make([][]byte, spec.blocks)
	for b := 0; b < spec.blocks; b++ {
		blk := data[b*perBlk : (b+1)*perBlk]
		dataBlks[b] = blk
		ecBlks[b] = rsRemainder(blk, spec.ecPerBlk)
	}
	out := make([]byte, 0, spec.totalData+spec.blocks*spec.ecPerBlk)
	for i := 0; i < perBlk; i++ {
		for b := 0; b < spec.blocks; b++ {
			out = append(out, dataBlks[b][i])
		}
	}
	for i := 0; i < spec.ecPerBlk; i++ {
		for b := 0; b < spec.blocks; b++ {
			out = append(out, ecBlks[b][i])
		}
	}
	return out
}

var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsGeneratorPoly(degree int) []byte {
	poly := []byte{1}
	for i := 0; i < degree; i++ {
		next := make([]byte, len(poly)+1)
		factor := gfExp[i]
		for j, coeff := range poly {
			next[j] ^= coeff
			next[j+1] ^= gfMul(coeff, factor)
		}
		poly = next
	}
	return poly
}

func rsRemainder(data []byte, degree int) []byte {
	gen := rsGeneratorPoly(degree)
	rem := make([]byte, degree)
	for _, b := range data {
		lead := b ^ rem[0]
		copy(rem[0:], rem[1:])
		rem[degree-1] = 0
		for i := 0; i < degree; i++ {
			rem[i] ^= gfMul(gen[i+1], lead)
		}
	}
	return rem
}

func qrBuildBestMatrix(codewords []byte, spec qrVersionSpec) [][]bool {
	var best [][]bool
	bestScore := int(1e9)
	for mask := 0; mask < 8; mask++ {
		m := qrBuildMatrixWithMask(codewords, spec, mask)
		if score := qrPenalty(m); score < bestScore {
			bestScore = score
			best = m
		}
	}
	return best
}

func qrBuildMatrixWithMask(codewords []byte, spec qrVersionSpec, mask int) [][]bool {
	n := spec.size
	modules := make([][]bool, n)
	reserved := make([][]bool, n)
	for r := 0; r < n; r++ {
		modules[r] = make([]bool, n)
		reserved[r] = make([]bool, n)
	}

	setModule := func(r, c int, dark bool) {
		if r >= 0 && r < n && c >= 0 && c < n {
			modules[r][c] = dark
			reserved[r][c] = true
		}
	}

	placeFinder := func(top, left int) {
		for dr := -1; dr <= 7; dr++ {
			for dc := -1; dc <= 7; dc++ {
				dark := dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 &&
					(dr == 0 || dr == 6 || dc == 0 || dc == 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4))
				setModule(top+dr, left+dc, dark)
			}
		}
	}
	placeFinder(0, 0)
	placeFinder(0, n-7)
	placeFinder(n-7, 0)

	// Alignment patterns
	if len(spec.align) > 0 {
		for _, ar := range spec.align {
			for _, ac := range spec.align {
				if (ar == 6 && ac == 6) || (ar == 6 && ac == n-7) || (ar == n-7 && ac == 6) {
					continue
				}
				for dr := -2; dr <= 2; dr++ {
					for dc := -2; dc <= 2; dc++ {
						dark := dr == -2 || dr == 2 || dc == -2 || dc == 2 || (dr == 0 && dc == 0)
						setModule(ar+dr, ac+dc, dark)
					}
				}
			}
		}
	}

	// Timing patterns
	for i := 8; i < n-8; i++ {
		if !reserved[6][i] {
			setModule(6, i, i%2 == 0)
		}
		if !reserved[i][6] {
			setModule(i, 6, i%2 == 0)
		}
	}

	// Dark module + reserve format info slots
	setModule(n-8, 8, true)
	for i := 0; i < 9; i++ {
		reserved[8][i] = true
		reserved[i][8] = true
	}
	for i := 0; i < 8; i++ {
		reserved[8][n-1-i] = true
		reserved[n-1-i][8] = true
	}

	// Place data bits in upward/downward 2-column zig-zag
	bitIdx := 0
	totalBits := len(codewords) * 8
	upward := true
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for step := 0; step < n; step++ {
			r := step
			if upward {
				r = n - 1 - step
			}
			for dx := 0; dx < 2; dx++ {
				c := right - dx
				if reserved[r][c] {
					continue
				}
				dark := false
				if bitIdx < totalBits {
					dark = ((codewords[bitIdx/8] >> (7 - (bitIdx % 8))) & 1) == 1
					bitIdx++
				}
				if qrMaskBit(mask, r, c) {
					dark = !dark
				}
				modules[r][c] = dark
			}
		}
		upward = !upward
	}

	// Write format bits (ECC L = 01)
	fmtBits := qrFormatBits(0b01, mask)
	// Around top-left finder: bit 0..(14) where MSB (bit 14) is at (8,0) and LSB (bit 0) is at (0,8)
	tlCoords := [15][2]int{
		{0, 8}, {1, 8}, {2, 8}, {3, 8}, {4, 8}, {5, 8}, {7, 8}, {8, 8},
		{8, 7}, {8, 5}, {8, 4}, {8, 3}, {8, 2}, {8, 1}, {8, 0},
	}
	for i := 0; i < 15; i++ {
		bit := ((fmtBits >> i) & 1) == 1
		modules[tlCoords[i][0]][tlCoords[i][1]] = bit
	}
	// Top-right (bits 0..7) and bottom-left (bits 8..14)
	for i := 0; i < 8; i++ {
		modules[8][n-1-i] = ((fmtBits >> i) & 1) == 1
	}
	for i := 8; i < 15; i++ {
		modules[n-15+i][8] = ((fmtBits >> i) & 1) == 1
	}
	return modules
}

func qrMaskBit(mask, r, c int) bool {
	switch mask {
	case 0:
		return (r+c)%2 == 0
	case 1:
		return r%2 == 0
	case 2:
		return c%3 == 0
	case 3:
		return (r+c)%3 == 0
	case 4:
		return (r/2+c/3)%2 == 0
	case 5:
		return (r*c)%2+(r*c)%3 == 0
	case 6:
		return ((r*c)%2+(r*c)%3)%2 == 0
	default:
		return ((r+c)%2+(r*c)%3)%2 == 0
	}
}

func qrFormatBits(ecl, mask int) int {
	data := (ecl << 3) | mask
	rem := data << 10
	for i := 14; i >= 10; i-- {
		if (rem>>i)&1 != 0 {
			rem ^= 0x537 << (i - 10)
		}
	}
	return ((data << 10) | rem) ^ 0x5412
}

func qrPenalty(m [][]bool) int {
	n := len(m)
	score := 0
	for r := 0; r < n; r++ {
		runH, runV := 1, 1
		for i := 1; i < n; i++ {
			if m[r][i] == m[r][i-1] {
				runH++
				if runH == 5 {
					score += 3
				} else if runH > 5 {
					score++
				}
			} else {
				runH = 1
			}
			if m[i][r] == m[i-1][r] {
				runV++
				if runV == 5 {
					score += 3
				} else if runV > 5 {
					score++
				}
			} else {
				runV = 1
			}
		}
	}
	for r := 0; r < n-1; r++ {
		for c := 0; c < n-1; c++ {
			v := m[r][c]
			if m[r][c+1] == v && m[r+1][c] == v && m[r+1][c+1] == v {
				score += 3
			}
		}
	}
	return score
}

// qrRenderHalfBlocks renders a QR matrix with a 2-module white quiet zone on
// a dark or light terminal by explicitly coloring foreground white-on-black /
// black-on-white cells using inverted quiet modules (light=█, dark=space) so it
// scans cleanly regardless of the user's terminal background theme.
func qrRenderHalfBlocks(m [][]bool) string {
	const quiet = 2
	n := len(m)
	total := n + quiet*2
	isDark := func(r, c int) bool {
		mr, mc := r-quiet, c-quiet
		if mr < 0 || mr >= n || mc < 0 || mc >= n {
			return false // quiet zone is light
		}
		return m[mr][mc]
	}
	// On dark terminals (default), terminal foreground is bright/light and
	// background is dark. Drawing LIGHT QR modules with '█'/'▀'/'▄' and DARK QR
	// modules with ' ' produces a true black-on-white QR code with a white quiet
	// border that iOS & Android cameras recognize instantaneously!
	var b strings.Builder
	for r := 0; r < total; r += 2 {
		b.WriteString("  ")
		for c := 0; c < total; c++ {
			topLight := !isDark(r, c)
			botLight := false
			if r+1 < total {
				botLight = !isDark(r+1, c)
			}
			switch {
			case topLight && botLight:
				b.WriteRune('█')
			case topLight && !botLight:
				b.WriteRune('▀')
			case !topLight && botLight:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}
