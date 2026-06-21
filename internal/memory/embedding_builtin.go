package memory

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"regexp"
	"strings"
)

// EmbeddingProvider turns text into fixed-size float vectors.
type EmbeddingProvider interface {
	Embed(ctx context.Context, texts []string) ([][]float32, error)
	Dimensions() int
	Name() string
}

type BuiltinEmbeddingProvider struct {
	dimensions int
}

func NewBuiltinEmbeddingProvider(dimensions int) *BuiltinEmbeddingProvider {
	if dimensions <= 0 {
		dimensions = DefaultEmbeddingDimensions
	}
	return &BuiltinEmbeddingProvider{dimensions: dimensions}
}

func (p *BuiltinEmbeddingProvider) Name() string { return EmbeddingProviderBuiltin }

func (p *BuiltinEmbeddingProvider) Dimensions() int { return p.dimensions }

func (p *BuiltinEmbeddingProvider) Embed(_ context.Context, texts []string) ([][]float32, error) {
	out := make([][]float32, 0, len(texts))
	for _, text := range texts {
		out = append(out, hashEmbedding(text, p.dimensions))
	}
	return out, nil
}

var tokenPattern = regexp.MustCompile(`[\p{L}\p{N}_:/.-]+`)

func hashEmbedding(text string, dimensions int) []float32 {
	if dimensions <= 0 {
		dimensions = DefaultEmbeddingDimensions
	}
	vec := make([]float32, dimensions)
	tokens := tokenPattern.FindAllString(strings.ToLower(text), -1)
	if len(tokens) == 0 {
		return vec
	}
	for _, token := range tokens {
		addTokenHash(vec, token, 1)
		if len(token) > 5 {
			for i := 0; i+3 <= len(token); i++ {
				addTokenHash(vec, token[i:i+3], 0.25)
			}
		}
	}
	normalizeVector(vec)
	return vec
}

func addTokenHash(vec []float32, token string, weight float32) {
	sum := sha256.Sum256([]byte(token))
	idx := int(binary.LittleEndian.Uint64(sum[:8]) % uint64(len(vec)))
	sign := float32(1)
	if sum[8]&1 == 1 {
		sign = -1
	}
	vec[idx] += sign * weight
}

func normalizeVector(vec []float32) {
	var norm float64
	for _, value := range vec {
		norm += float64(value * value)
	}
	if norm == 0 {
		return
	}
	scale := float32(1 / math.Sqrt(norm))
	for i := range vec {
		vec[i] *= scale
	}
}

func cosine(a, b []float32) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	var dot float64
	var na float64
	var nb float64
	for i := range a {
		dot += float64(a[i] * b[i])
		na += float64(a[i] * a[i])
		nb += float64(b[i] * b[i])
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}
