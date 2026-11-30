package main

import "testing"

func TestParseImageReferenceRequiresImmutableDigestReference(t *testing.T) {
	valid, ok := parseImageReference("registry.example:5000/team/api@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if !ok || valid.Registry != "registry.example:5000" || valid.Repository != "team/api" || valid.Digest == "" {
		t.Fatalf("valid digest reference was rejected: %+v, %v", valid, ok)
	}
	for _, value := range []string{
		"registry.example/team/api:latest",
		"registry.example/team/api@sha256:bad",
		"/team/api@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"registry.example/team/api:latest@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	} {
		parsed, ok := parseImageReference(value)
		if ok {
			t.Fatalf("parser accepted malformed or tagged reference %q: %+v", value, parsed)
		}
	}
}
