package cachelock

import "testing"

func TestTrivyCacheReservedUntilReleased(t *testing.T) {
	dir := t.TempDir()
	_, release, err := Trivy(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, unlock, err := Trivy(dir); err == nil {
		unlock()
		t.Fatal("same cache was acquired twice")
	}
	release()
	_, unlock, err := Trivy(dir)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}
