package refresh

import "testing"

// B97: family locks are dropped once no refresh holds them.
func TestB97_FamilyLocksReleased(t *testing.T) {
	s := &Service{}
	a := s.lockFamily("f1")
	b := s.lockFamily("f2")
	a()
	b()
	if n := len(s.familyLocks); n != 0 {
		t.Fatalf("%d locks left", n)
	}
}
