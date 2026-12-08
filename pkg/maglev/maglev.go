// Package maglev builds the lookup table of the Maglev consistent hashing
// algorithm (Eisenbud et al., NSDI 2016), extended with backend weights.
package maglev

import (
	"errors"
	"fmt"
	"math/big"
	"slices"
)

// Backend is one participant in the table.
type Backend struct {
	// Key identifies the backend across table builds. It alone decides which
	// slots the backend prefers, so a backend keeps most of its slots when
	// others come and go.
	Key uint64
	// Weight is the backend's share of the table relative to the others.
	Weight int
}

const free = -1

// Table returns a table of the given size in which every slot holds the index
// of the backend that owns it. Each backend owns a share of the slots
// proportional to its weight. The result depends only on the keys and
// weights, not on the order of backends.
//
// The size must be prime, and should be at least 100 times the number of
// backends for the shares to be accurate.
func Table(size int, backends []Backend) ([]int, error) {
	if err := validate(size, backends); err != nil {
		return nil, err
	}

	order := make([]int, len(backends))
	walks := make([]walk, len(backends))
	maxWeight := 0
	for i, b := range backends {
		order[i] = i
		walks[i] = newWalk(b.Key, size)
		maxWeight = max(maxWeight, b.Weight)
	}
	slices.SortFunc(order, func(a, b int) int {
		return compare(backends[a].Key, backends[b].Key)
	})

	table := make([]int, size)
	for i := range table {
		table[i] = free
	}

	// Backends take turns claiming their next preferred free slot. A backend
	// earns its weight in credit every round and claims a slot each time the
	// credit reaches the largest weight, so claims are interleaved in
	// proportion to the weights.
	credit := make([]int, len(backends))
	for filled := 0; ; {
		for _, i := range order {
			credit[i] += backends[i].Weight
			if credit[i] < maxWeight {
				continue
			}
			credit[i] -= maxWeight

			table[walks[i].nextFree(table)] = i
			if filled++; filled == size {
				return table, nil
			}
		}
	}
}

func validate(size int, backends []Backend) error {
	if !big.NewInt(int64(size)).ProbablyPrime(0) {
		return fmt.Errorf("table size %d is not prime", size)
	}
	if len(backends) == 0 {
		return errors.New("no backends")
	}

	seen := make(map[uint64]struct{}, len(backends))
	for i, b := range backends {
		if b.Weight < 1 {
			return fmt.Errorf("backend %d: weight %d is not positive", i, b.Weight)
		}
		if _, dup := seen[b.Key]; dup {
			return fmt.Errorf("backend %d: duplicate key %d", i, b.Key)
		}
		seen[b.Key] = struct{}{}
	}
	return nil
}

// walk visits every slot of the table exactly once, in an order derived from
// a backend's key. The step is in [1, size) and the size is prime, so the
// sequence is a permutation of the slots.
type walk struct {
	pos, step, size uint64
}

func newWalk(key uint64, size int) walk {
	n := uint64(size)
	offset := mix(key)
	return walk{pos: offset % n, step: mix(offset)%(n-1) + 1, size: n}
}

func (w *walk) nextFree(table []int) uint64 {
	for table[w.pos] != free {
		w.advance()
	}
	slot := w.pos
	w.advance()
	return slot
}

func (w *walk) advance() {
	w.pos = (w.pos + w.step) % w.size
}

// mix is the SplitMix64 finalizer: every input bit affects every output bit,
// so similar keys, such as neighbouring addresses, get unrelated walks.
func mix(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ x>>30) * 0xbf58476d1ce4e5b9
	x = (x ^ x>>27) * 0x94d049bb133111eb
	return x ^ x>>31
}

func compare(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
