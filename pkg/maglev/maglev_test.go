package maglev

import (
	"math"
	"math/rand/v2"
	"testing"
)

const tableSize = 65537

func equalBackends(n int) []Backend {
	backends := make([]Backend, n)
	for i := range backends {
		backends[i] = Backend{Key: uint64(0x0a00000b + i), Weight: 1}
	}
	return backends
}

func build(t testing.TB, backends []Backend) []int {
	t.Helper()
	table, err := Table(tableSize, backends)
	if err != nil {
		t.Fatal(err)
	}
	return table
}

func slotCounts(table []int, backends int) []int {
	counts := make([]int, backends)
	for _, owner := range table {
		counts[owner]++
	}
	return counts
}

// owners maps every slot to the key of its owner, so tables built from
// different backend lists can be compared.
func owners(table []int, backends []Backend) []uint64 {
	keys := make([]uint64, len(table))
	for slot, owner := range table {
		keys[slot] = backends[owner].Key
	}
	return keys
}

func TestEqualWeightsShareTheTableEvenly(t *testing.T) {
	for _, n := range []int{1, 2, 3, 10, 100, 256} {
		counts := slotCounts(build(t, equalBackends(n)), n)
		low, high := tableSize/n, tableSize/n+1
		for i, c := range counts {
			if c < low || c > high {
				t.Errorf("%d backends: backend %d owns %d slots, want %d or %d", n, i, c, low, high)
			}
		}
	}
}

func TestSharesFollowWeights(t *testing.T) {
	backends := []Backend{{Key: 1, Weight: 1}, {Key: 2, Weight: 2}, {Key: 3, Weight: 5}, {Key: 4, Weight: 100}}
	counts := slotCounts(build(t, backends), len(backends))

	total := 0
	for _, b := range backends {
		total += b.Weight
	}
	for i, b := range backends {
		want := float64(tableSize) * float64(b.Weight) / float64(total)
		if math.Abs(float64(counts[i])-want) > 2 {
			t.Errorf("weight %d owns %d slots, want %.1f", b.Weight, counts[i], want)
		}
	}
}

func TestTableIgnoresBackendOrder(t *testing.T) {
	backends := equalBackends(20)
	backends[3].Weight, backends[7].Weight = 4, 9
	want := owners(build(t, backends), backends)

	shuffled := append([]Backend(nil), backends...)
	rand.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
	got := owners(build(t, shuffled), shuffled)

	for slot := range want {
		if got[slot] != want[slot] {
			t.Fatalf("slot %d owned by %#x, want %#x", slot, got[slot], want[slot])
		}
	}
}

// disruption returns the fraction of slots whose owner changed although it is
// present in both tables. These are flows that move without having to.
func disruption(before, after []uint64, removed uint64) float64 {
	moved := 0
	for slot := range before {
		if before[slot] != removed && before[slot] != after[slot] {
			moved++
		}
	}
	return float64(moved) / float64(len(before))
}

func TestRemovingABackendMovesFewOtherSlots(t *testing.T) {
	for _, n := range []int{3, 10, 100} {
		backends := equalBackends(n)
		before := owners(build(t, backends), backends)

		remaining := backends[1:]
		after := owners(build(t, remaining), remaining)

		if moved := disruption(before, after, backends[0].Key); moved > 0.02 {
			t.Errorf("%d backends: %.2f%% of slots moved between surviving backends, want under 2%%", n, moved*100)
		}
	}
}

func TestChangingAWeightMovesFewOtherSlots(t *testing.T) {
	backends := equalBackends(10)
	before := owners(build(t, backends), backends)

	reweighted := append([]Backend(nil), backends...)
	reweighted[0].Weight = 2
	after := owners(build(t, reweighted), reweighted)

	moved := 0
	for slot := range before {
		if before[slot] != after[slot] && after[slot] != backends[0].Key {
			moved++
		}
	}
	if fraction := float64(moved) / tableSize; fraction > 0.02 {
		t.Errorf("%.2f%% of slots moved between other backends, want under 2%%", fraction*100)
	}
}

func TestInvalidInput(t *testing.T) {
	tests := []struct {
		name     string
		size     int
		backends []Backend
	}{
		{"size not prime", 65536, equalBackends(3)},
		{"size zero", 0, equalBackends(3)},
		{"no backends", tableSize, nil},
		{"zero weight", tableSize, []Backend{{Key: 1, Weight: 0}}},
		{"negative weight", tableSize, []Backend{{Key: 1, Weight: -1}}},
		{"duplicate key", tableSize, []Backend{{Key: 1, Weight: 1}, {Key: 1, Weight: 2}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Table(tt.size, tt.backends); err == nil {
				t.Error("want an error")
			}
		})
	}
}

func BenchmarkTable(b *testing.B) {
	for _, n := range []int{3, 256} {
		backends := equalBackends(n)
		b.Run(map[int]string{3: "3-backends", 256: "256-backends"}[n], func(b *testing.B) {
			for b.Loop() {
				build(b, backends)
			}
		})
	}
}
