package accounts

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func withParams(t *testing.T, p argonParams) {
	t.Helper()
	old := current
	current = p
	t.Cleanup(func() { current = old })
}

func TestArgon2idConstants(t *testing.T) {
	withParams(t, argonParams{m: argonMemoryKiB, t: argonTime, p: argonThreads})
	h, err := hashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Fatalf("hash = %s", h[:40])
	}
	p, err := parsePHC(h)
	if err != nil || len(p.salt) != 16 || len(p.sum) != 32 {
		t.Fatalf("salt %d tag %d err %v", len(p.salt), len(p.sum), err)
	}
	if NeedsRehash(h) {
		t.Fatal("a fresh hash needs no rehash")
	}
	if !verifyPassword("correct horse battery staple", h) || verifyPassword("correct horse battery stapl", h) {
		t.Fatal("verify")
	}
	h2, _ := hashPassword("correct horse battery staple")
	if h == h2 {
		t.Fatal("two hashes of one password are equal: the salt is not random")
	}
}

func TestVerifyIsNormalisedAndExact(t *testing.T) {
	h, _ := hashPassword("ｐａｓｓｗｏｒｄ１２３４５６") // full-width, NFKC-folds to ASCII
	if !verifyPassword("password123456", h) {
		t.Fatal("NFKC: the full-width and ASCII forms are one password")
	}
	if verifyPassword("Password123456", h) || verifyPassword("password123456 ", h) || verifyPassword("", h) {
		t.Fatal("case and spaces count")
	}
	// the tag is compared whole: a flipped first or last bit, or a shortened tag, fails
	p, _ := parsePHC(h)
	for _, i := range []int{0, len(p.sum) - 1} {
		bad := append([]byte(nil), p.sum...)
		bad[i] ^= 1
		if verifyPassword("password123456", encodePHC(p.argonParams, p.salt, bad)) {
			t.Fatalf("a changed tag byte %d verified", i)
		}
	}
	if verifyPassword("password123456", encodePHC(p.argonParams, p.salt, p.sum[:16])) {
		t.Fatal("a truncated tag verified")
	}
}

func TestMalformedAndHostileHashesNeverVerify(t *testing.T) {
	good, _ := hashPassword("x")
	for _, bad := range []string{
		"", "plain", "$argon2i$v=19$m=64,t=1,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=18$m=64,t=1,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=64,t=1,p=0$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=999999999,t=1,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA", // would exhaust memory
		"$argon2id$v=19$m=64,t=4000000000,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=65537,t=1,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA", // more than one slot's memory
		"$argon2id$v=19$m=64,t=7,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA",    // too many passes
		"$argon2id$v=19$m=1024,t=1,p=9$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA",  // too many lanes
		"$argon2id$v=19$m=64,t=1,p=1$A$AAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=64,t=1,p=1$AAAAAAAAAAAAAAAA$A",
		"$argon2id$v=19$m=64,t=1,p=1$!!$!!",
		good + "$extra", good[:len(good)-1],
	} {
		if verifyPassword("x", bad) {
			t.Errorf("%q verified", bad)
		}
		if bad != good && !NeedsRehash(bad) {
			t.Errorf("%q needs no rehash", bad)
		}
	}
}

func TestRaisedParametersRehashAtNextSignIn(t *testing.T) {
	withParams(t, argonParams{m: 64, t: 1, p: 1})
	h := NewHasher()
	old, err := h.Hash(context.Background(), ClassNormal, "a long passphrase here")
	if err != nil {
		t.Fatal(err)
	}
	if ok, rehash, err := h.Verify(context.Background(), ClassNormal, "a long passphrase here", old); !ok || rehash || err != nil {
		t.Fatalf("same parameters: ok=%v rehash=%v err=%v", ok, rehash, err)
	}
	current = argonParams{m: 128, t: 2, p: 1} // the constants were raised
	ok, rehash, err := h.Verify(context.Background(), ClassNormal, "a long passphrase here", old)
	if !ok || !rehash || err != nil {
		t.Fatalf("raised parameters: ok=%v rehash=%v err=%v", ok, rehash, err)
	}
	if ok, rehash, _ := h.Verify(context.Background(), ClassNormal, "wrong passphrase!!", old); ok || rehash {
		t.Fatal("a wrong password must not ask for a rehash")
	}
	nu, _ := h.Hash(context.Background(), ClassNormal, "a long passphrase here")
	if p, _ := parsePHC(nu); p.m != 128 || p.t != 2 {
		t.Fatalf("new hash parameters %+v", p.argonParams)
	}
	if !verifyPassword("a long passphrase here", old) {
		t.Fatal("the stored parameters, not the constants, are used to verify")
	}
}

func TestSlots(t *testing.T) {
	ctx := context.Background()
	s := NewSlots(3, 40*time.Millisecond) // two general slots and one reserved
	r1, err := s.acquire(ctx, ClassNormal)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := s.acquire(ctx, ClassNormal)
	if err != nil {
		t.Fatal(err)
	}
	// the general slots are full: a normal attempt waits its queue and gets busy, although the reserved slot is free
	start := time.Now()
	if _, err := s.acquire(ctx, ClassNormal); !errors.Is(err, ErrBusy) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) < 30*time.Millisecond {
		t.Fatal("busy came before the queue time ran out")
	}
	// the reserved slot takes re-authentication and known networks
	rr, err := s.acquire(ctx, ClassPriority)
	if err != nil {
		t.Fatalf("the reserved slot is not available: %v", err)
	}
	if _, err := s.acquire(ctx, ClassPriority); !errors.Is(err, ErrBusy) {
		t.Fatalf("all three are in use: %v", err)
	}
	// a waiting attempt gets a slot as soon as one is released
	got := make(chan error, 1)
	go func() {
		rel, err := s.acquire(context.Background(), ClassNormal)
		got <- err
		if rel != nil {
			rel()
		}
	}()
	time.Sleep(5 * time.Millisecond)
	r1()
	if err := <-got; err != nil {
		t.Fatalf("waiter: %v", err)
	}
	r2()
	rr()
	// a cancelled caller stops waiting
	cctx, cancel := context.WithCancel(ctx)
	f1, _ := s.acquire(ctx, ClassNormal)
	f2, _ := s.acquire(ctx, ClassNormal)
	s.queue = time.Minute
	cancel()
	if _, err := s.acquire(cctx, ClassNormal); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	f1()
	f2()
}

func TestSlotsBoundTheNumberOfHashesInFlight(t *testing.T) {
	withParams(t, argonParams{m: 1024, t: 1, p: 1})
	h := NewHasherWith(NewSlots(3, 5*time.Second))
	var mu sync.Mutex
	inflight, peak := 0, 0
	probe := func() {
		mu.Lock()
		inflight++
		peak = max(peak, inflight)
		mu.Unlock()
		time.Sleep(10 * time.Millisecond)
		mu.Lock()
		inflight--
		mu.Unlock()
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, err := h.slots.acquire(context.Background(), ClassPriority)
			if err != nil {
				t.Error(err)
				return
			}
			defer rel()
			probe()
		}()
	}
	wg.Wait()
	if peak > 3 {
		t.Fatalf("%d hashes ran at once, the slots allow 3", peak)
	}
	// and the public calls go through the slots
	if err := h.Dummy(context.Background(), ClassNormal, "x"); err != nil {
		t.Fatal(err)
	}
	if hash, err := h.Hash(context.Background(), ClassPriority, "a b c d e f g h i j k"); err != nil || hash == "" {
		t.Fatal(err)
	}
}

func TestPasswordRules(t *testing.T) {
	rules := PasswordRules{Username: "alice", Host: "rackbook.example.com"}
	code := func(pw string, r PasswordRules) string {
		err := CheckPassword(pw, r)
		var pe *PasswordError
		if errors.As(err, &pe) {
			return pe.Code
		}
		if err != nil {
			return "error: " + err.Error()
		}
		return ""
	}
	// n characters that are varied: no unit repeats (a repeated unit is weak) and no run is long
	long := func(n int) string {
		const alphabet = "abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.,;"
		out, x := make([]byte, n), uint32(7)
		for i := range out {
			x = x*1103515245 + 12345
			out[i] = alphabet[(x>>16)%uint32(len(alphabet))]
		}
		return string(out)
	}
	for _, c := range []struct {
		name string
		pw   string
		r    PasswordRules
		want string
	}{
		{"eleven characters", "elevenchars", rules, PwTooShort},
		{"twelve characters", "twelve chars", rules, ""},
		{"no composition rules: lower case words only", "correcthorsebatterystaple", rules, ""},
		{"no composition rules: no digit, no capital, no symbol", "just some plain words", rules, ""},
		{"characters, not bytes", strings.Repeat("é", 12), PasswordRules{}, PwWeak}, // 12 characters, but one unit repeated
		{"characters, not bytes (varied)", "éàüöçñßøåæœž", PasswordRules{}, ""},
		{"U+FDFA is one character, not eighteen", "\ufdfa", PasswordRules{}, PwTooShort},
		{"U+FDFA twelve times is 216 characters once folded", strings.Repeat("\ufdfa", 12), PasswordRules{}, PwTooLong},
		{"U+FDFA among varied characters counts as one", "\ufdfa" + "abcdefghij", PasswordRules{}, PwTooShort},
		{"128 characters", strings.Repeat("xk2q", 32), PasswordRules{}, PwWeak}, // long enough, but a repeated unit
		{"128 varied characters", long(128), PasswordRules{}, ""},
		{"129 characters", long(129), PasswordRules{}, PwTooLong},
		{"NFKC: eleven full-width characters are eleven", "ｐａｓｓｗｏｒｄ１２３", PasswordRules{}, PwTooShort},
		{"NFKC: a ligature is one character, not two", "ﬁﬁﬁﬁﬁﬁ", PasswordRules{}, PwTooShort}, // 6 typed, 12 once folded: the smaller counts
		{"common, any case", "PassWord123456", PasswordRules{}, PwCommon},
		{"common: a keyboard walk", "1q2w3e4r5t6y", PasswordRules{}, PwCommon},
		{"common: full-width form folds first", "ｐａｓｓｗｏｒｄ１２３４５６", PasswordRules{}, PwCommon},
		{"one character repeated", "aaaaaaaaaaaa", PasswordRules{}, PwWeak},
		{"a short unit repeated", "xyzxyzxyzxyz", PasswordRules{}, PwWeak},
		{"contains the username", "my-alice-is-here-1", rules, PwContainsUsername},
		{"contains the username, any case", "MY-ALICE-IS-HERE-1", rules, PwContainsUsername},
		{"a short username is not looked for", "xx-has-an-a-in-it-1", PasswordRules{Username: "a"}, ""},
		{"contains the host", "log in at rackbook.example.com", rules, PwContainsHost},
		{"contains the host from a URL with a port", "rackbook.example.com is the one", PasswordRules{Host: "https://rackbook.example.com:8443/x"}, PwContainsHost},
		{"min 12 is the floor", "twelve chars", PasswordRules{MinLen: 12}, ""},
		{"min 20 asks for 20", "twelve chars here", PasswordRules{MinLen: 20}, PwTooShort},
		{"min 64", long(64), PasswordRules{MinLen: 64}, ""},
		{"min 64 refuses 63", long(63), PasswordRules{MinLen: 64}, PwTooShort},
		{"a setting below 12 is refused", "twelve chars", PasswordRules{MinLen: 8}, "error: password_min_length must be 12 to 64"},
		{"a setting above 64 is refused", "twelve chars", PasswordRules{MinLen: 65}, "error: password_min_length must be 12 to 64"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := code(c.pw, c.r)
			if got != c.want {
				t.Fatalf("code = %q, want %q", got, c.want)
			}
		})
	}
	if err := CheckPassword("short", rules); err == nil || !strings.Contains(err.Error(), "at least 12 characters") {
		t.Fatalf("message: %v", err)
	}
}

// The strength rules (design-local-accounts.md, 4.2): each with passwords it refuses and passwords it accepts.
func TestPasswordStrengthRules(t *testing.T) {
	for _, c := range []struct {
		name   string
		pw     string
		want   string
		reason string
	}{
		// fewer than 5 distinct characters, with no repeated unit and no run, so that only this rule decides
		{"four distinct characters", "abbacbcaabcbcacb", PwWeak, "4 distinct"},
		{"three distinct characters", "abbcbcaacbabcbacb", PwWeak, "3 distinct"},
		{"Chinese, four distinct characters", "你好世好界你世界好你界世好", PwWeak, "4 distinct"},
		{"five distinct characters is enough for this rule", "abbacbcaabcbcdcbe", "", "5 distinct"},
		// one unit repeated at least twice (the unit at most half the length), with at least 5 distinct characters, so that
		// only this rule decides
		{"unit of 5", "k7!qZk7!qZk7!qZ", PwWeak, "5 distinct, period 5"},
		{"unit of 6, last repetition cut short", "m3#vRtm3#vRtm3#v", PwWeak, ""},
		{"unit of half the length", "x9Lp2Wx9Lp2W", PwWeak, "exactly twice"},
		{"Chinese unit of 6 characters", "今天天气很好今天天气很好", PwWeak, ""},
		{"a unit of more than half the length is not a repeat", "x9Lp2Wx9Lp2Wq", "", "13 characters, the unit would be 6 with a tail that differs"},
		{"a passphrase typed twice", "correct horse battery staple correct horse battery staple", "", "unit of 29"},
		{"a random string of 18 typed twice", "x9Lp2Wq7Zm4Rt8Ks3Vx9Lp2Wq7Zm4Rt8Ks3V", "", "unit of 18"},
		{"a unit of 12 typed twice", "x9Lp2Wq7Zm4Rx9Lp2Wq7Zm4R", "", "12 is not shorter than 12"},
		{"a long word's padding is capped: digits and a longer word", "482917349921056thisismypassword", "", "15 digits"},
		{"a unit of 11 typed twice", "x9Lp2Wq7Zm4x9Lp2Wq7Zm4", PwWeak, ""},
		{"almost repeated", "x9Lp2Wx9Lp2Q", "", "one character differs"},
		// the same word three times or more, whatever the separators
		{"a word three times, different separators", "tiger-7 tiger-93 tiger", PwWeak, ""},
		{"a base word four times", "love love love love", PwCommon, ""},
		{"a word three times, with symbols", "tiger-tiger-tiger!", PwWeak, ""},
		{"a word twice is not enough for this rule", "tiger-tiger-lily", "", ""},
		{"single letters between digits are not a word", "9x!27x#4x@81", "", ""},
		{"single letters between digits (a)", "7a#9a@2a!8a%", "", ""},
		{"single letters between digits (b)", "48x73x91x26x", "", ""},
		{"three different words", "tiger and tiger and lion", "", ""},
		// runs
		{"digits ascending, but on the list", "123456789012", PwCommon, ""},
		{"digits ascending, not on the list", "345678901234", PwWeak, ""},
		{"digits descending", "987654321098", PwWeak, ""},
		{"letters ascending", "cdefghijklmn", PwWeak, ""},
		{"letters descending", "yxwvutsrqpon", PwWeak, ""},
		{"keyboard row", "ertyuiopasdf", PwWeak, ""},
		{"keyboard row backwards", "lkjhgfdsa9x7", PwWeak, ""},
		{"keyboard row, any case", "AsDfGhJkL;mn", PwWeak, ""},
		{"azerty row", "azertyuiopqs", PwWeak, ""},
		{"two runs side by side", "abcdef" + "uvwxyz", PwWeak, ""},
		{"a run of exactly 4, twice, is eight of twelve", "abcdwxyz9q!m", PwWeak, "boundary"},
		{"runs of 3 are not runs", "abcwxy9q!m2z", "", "boundary"},
		{"a single run of 4 in twelve is not most", "abcd9q!m2zxw", "", ""},
		{"a run with a short tail", "cdefghijklmn" + "9", PwWeak, ""},
		{"a run of seven in twelve", "abcdefg" + "x9m2q", PwWeak, "7 of 12 is more than half"},
		{"a run of six in twelve is not most", "abcdef" + "x9m2q!", "", "6 of 12 is half"},
		{"a run of three is not a run", "abc" + "x9m2q!z4w8", "", ""},
		{"passphrase with a few runs", "my password is abcd, then wxyz and 1234 again", "", ""},
		// deny list entry padded with digits or symbols (at most 4 in each stretch), or repeated
		{"entry plus digits", "password1234", PwCommon, ""},
		{"entry plus symbols", "password!!!!", PwCommon, ""},
		{"entry, any case, plus digits", "PassWord2024", PwCommon, ""},
		{"digits before the entry", "2024password", PwCommon, ""},
		{"entry with padding on both sides", "12password34", PwCommon, ""},
		{"entry repeated", "passwordpassword", PwCommon, ""},
		{"entry repeated with a space", "password password", PwCommon, ""},
		{"entry repeated three times with a tail", "iloveyouiloveyouiloveyou99", PwCommon, ""},
		{"entry repeated around digits", "password1234password", PwCommon, ""},
		{"base word repeated with spaces", "summer summer summer", PwCommon, ""},
		{"entry in full-width form", "ｐａｓｓｗｏｒｄ！！！！", PwCommon, ""},
		// a year and a mark are padding: fewer than max(8, the word's length) characters in all
		{"word, a year and a mark", "Password2024!", PwCommon, ""},
		{"word, a year and two marks", "Password2025!!", PwCommon, ""},
		{"another word, a year and a mark", "Sunshine2024!", PwCommon, ""},
		{"a short word, a year and two marks", "Monkey2024!@", PwCommon, ""},
		{"a space before the year", "Password 2024!", PwCommon, ""},
		{"a mark before the digits", "password!2345", PwCommon, ""},
		{"seven symbols after an eight-letter word", "password!!!!!!!", PwCommon, "7 < 8"},
		{"eight symbols after an eight-letter word", "password!!!!!!!!", "", "8 is not less than 8"},
		{"eight digits after an eight-letter word", "password12345678", "", ""},
		{"a long run of digits and a word", "4829 1734 9921 0562 hello", "", "20 characters of padding"},
		{"digit groups and a deny-list word", "8301-5527-9946-3318-love", "", ""},
		{"seventeen digits and a base word", "93847561029384756test", "", ""},
		{"an entry inside a longer phrase is fine", "my password is not what it was", "", ""},
		{"an entry plus a word is fine", "password-and-a-giraffe", "", ""},
		{"an entry twice with another word between", "password giraffe password", "", ""},
		// passphrases and other realistic secrets are accepted, with no composition rule
		{"four plain words", "correct horse battery staple", "", ""},
		{"plain lower case words, no separators", "mytrainleavesatseven", "", ""},
		{"a sentence", "The cat sat on 3 warm mats.", "", ""},
		{"random-looking", "x7Qm2vRt9LpZ", "", ""},
		{"Chinese sentence", "今天天气很好我们去公园散步吧", "", ""},
		{"Chinese, 10 characters are 30 bytes and too short", "春眠不觉晓处处闻啼鸟", PwTooShort, "10 characters"},
		{"Chinese, exactly 12 characters", "春眠不觉晓处处闻啼鸟夜来", "", ""},
		{"Chinese, 11 characters is too short", "春眠不觉晓处处闻啼鸟夜", PwTooShort, ""},
		{"Japanese and Latin mixed", "猫と犬とtea時間ですよ", "", ""},
		{"Greek", "καλημέραστονκόσμο", "", ""},
		{"accented Latin", "Ça va très bien, merci", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := CheckPassword(c.pw, PasswordRules{})
			got := ""
			var pe *PasswordError
			if errors.As(err, &pe) {
				got = pe.Code
			} else if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Fatalf("code = %q, want %q", got, c.want)
			}
		})
	}
}

// Each weak-by-structure rule is exercised by a password that no other rule would refuse, so that none is dead code.
func TestEachStructureRuleDecidesOnItsOwn(t *testing.T) {
	for _, c := range []struct {
		name, pw string
		which    string // distinct, unit, word or runs
	}{
		{"distinct", "abbacbcaabcbcacb", "distinct"},
		{"unit", "k7!qZk7!qZk7!qZ", "unit"},
		{"unit of half the length", "x9Lp2Wx9Lp2W", "unit"},
		{"word", "tiger-7 tiger-93 tiger", "word"},
		{"runs", "abcdwxyz9q!m", "runs"},
	} {
		r := []rune(c.pw)
		ws, _ := words(c.pw)
		got := map[string]bool{"distinct": distinct(r) < minDistinct, "unit": repeatedUnit(r, MinPasswordLenDefault), "word": repeatedWord(ws), "runs": 2*runCovered(r) > len(r)}
		for rule, v := range got {
			if v != (rule == c.which) {
				t.Errorf("%s: rule %s = %v", c.name, rule, v)
			}
		}
	}
	if repeatedUnit([]rune("x9Lp2Wx9Lp2Wq"), MinPasswordLenDefault) || repeatedUnit([]rune("abcdefghijkl"), MinPasswordLenDefault) {
		t.Error("a unit that does not repeat is not a repeated unit")
	}
	// only letters count for a base word: the entry with digits inside it is not one
	if commonBase["q2w3e4r5t6y"] || commonBase["1q2w3e4r5t6y"] {
		t.Error("an entry with digits inside is not a base word")
	}
	if !commonBase["password"] || !commonBase["love"] {
		t.Error("base words are missing")
	}
}

// Characters are counted as characters (runes after NFKC), never as bytes, by every strength rule.
func TestPasswordStrengthCountsCharactersNotBytes(t *testing.T) {
	// 12 characters of 3 bytes each: a run, a repeat and a distinct count are all about characters
	if err := CheckPassword("一二三四五六七八九十甲乙", PasswordRules{}); err != nil {
		t.Fatalf("twelve varied characters: %v", err)
	}
	if got := distinct([]rune("你好世界你好世界")); got != 4 {
		t.Fatalf("distinct = %d, want 4 (not the bytes)", got)
	}
	if !repeatedUnit([]rune("你好你好你好你好"), MinPasswordLenDefault) {
		t.Fatal("a repeated unit of two Chinese characters is a unit")
	}
	// consecutive code points are a run in any script
	if got := runCovered([]rune("αβγδεζηθικλμ")); got != 12 {
		t.Fatalf("covered = %d", got)
	}
}

// The deny list stays small: it is a list of the most common passwords, not a gate on its size.
func TestCommonListShape(t *testing.T) {
	set := common()
	if len(set) < 200 {
		t.Fatalf("the embedded list has %d entries", len(set))
	}
	for p := range set {
		if p != fold(p) {
			t.Fatalf("entry %q is not folded", p)
		}
	}
	if !set["123456789012"] || !set["qwertyuiop12"] {
		t.Fatal("expected entries are missing")
	}
	if !commonBase["password"] {
		t.Fatal("the base word of an entry is missing")
	}
}

func TestPasswordsAreNotRecordedByTheTestHelpers(t *testing.T) {
	// the PHC string carries no part of the password
	h, _ := hashPassword("a long unusual passphrase")
	if strings.Contains(h, "passphrase") || strings.Contains(h, base64.RawStdEncoding.EncodeToString([]byte("passphrase"))) {
		t.Fatal("the hash shows the password")
	}
}

func TestStoredParametersAtTheCapAreAccepted(t *testing.T) {
	for _, h := range []string{
		"$argon2id$v=19$m=65536,t=6,p=8$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA",
	} {
		if _, err := parsePHC(h); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
}

// The unit that makes a repeat weak is shorter than the configured minimum length.
func TestRepeatedUnitFollowsTheConfiguredMinimum(t *testing.T) {
	twice := "x9Lp2Wq7Zm4Rx9Lp2Wq7Zm4R" // a unit of 12, twice (24 characters)
	if err := CheckPassword(twice, PasswordRules{}); err != nil {
		t.Fatalf("minimum 12: a unit of 12 typed twice is accepted: %v", err)
	}
	var pe *PasswordError
	if err := CheckPassword(twice, PasswordRules{MinLen: 20}); !errors.As(err, &pe) || pe.Code != PwWeak {
		t.Fatalf("minimum 20: a unit of 12 is shorter than the minimum, so its repeat is weak: %v", err)
	}
	// a unit of 20 typed twice is a password of its own at minimum 20
	unit := "x9Lp2Wq7Zm4Rt8Ks3VcN"
	if err := CheckPassword(unit+unit, PasswordRules{MinLen: 20}); err != nil {
		t.Fatalf("minimum 20: a unit of 20 typed twice is accepted: %v", err)
	}
	if err := CheckPassword(unit[:19]+unit[:19], PasswordRules{MinLen: 20}); !errors.As(err, &pe) || pe.Code != PwWeak {
		t.Fatalf("minimum 20: a unit of 19 typed twice is weak: %v", err)
	}
}
