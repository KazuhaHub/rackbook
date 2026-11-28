//go:build race

package localauth

// under the race detector everything is several times slower: fewer samples per population keep the run to a minute
const timingSamples = 800
