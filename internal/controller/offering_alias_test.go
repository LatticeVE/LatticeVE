package controller

import "testing"

func TestResolveOfferingIDAlias(t *testing.T) {
	const idA = "11111111-1111-4111-8111-111111111111"
	const idB = "22222222-2222-4222-8222-222222222222"

	if got, err := resolveOfferingIDAlias(idA, "", "offering_id", "instance_type_id"); err != nil || got != idA {
		t.Fatalf("canonical only = (%q, %v)", got, err)
	}
	if got, err := resolveOfferingIDAlias("", idB, "offering_id", "instance_type_id"); err != nil || got != idB {
		t.Fatalf("alias only = (%q, %v)", got, err)
	}
	if got, err := resolveOfferingIDAlias(idA, "11111111-1111-4111-8111-111111111111", "offering_id", "instance_type_id"); err != nil || got != idA {
		t.Fatalf("matching both = (%q, %v)", got, err)
	}
	if _, err := resolveOfferingIDAlias(idA, idB, "offering_id", "instance_type_id"); err == nil {
		t.Fatal("expected mismatch error when both differ")
	}
}
