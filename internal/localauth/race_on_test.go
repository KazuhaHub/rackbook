//go:build race

package localauth

// raceDetector says the tests run under the race detector, which slows every population unevenly.
const raceDetector = true
